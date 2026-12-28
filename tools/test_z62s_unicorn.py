#!/usr/bin/env python3
"""Unicorn Cortex-A9 end-to-end verification of P2 Z62S SLA host + Z62SLA.BIN AI worker.

Verifies:
  1. Cold fallback through the QEMU IMBS entry gateway:
     - Preserves original STLFMT call and SLA IMBS RAM slot
     - No extension state writes or packets before valid versioned PING
  2. Streams the real Z62SLA.BIN over OP_LOAD_BEGIN/CHUNK/COMMIT:
     - Verifies IEEE CRC-32 match
     - Verifies DCache clean (0x10039794) + ICache inv (0x100396D8)
     - Verifies armed == 1 and OP_LOAD_REPLY(status=0)
  3. Stream 22 chunks of h3, check cold boot, both heads and split LiveView.
     Verify local-only operation, busy pauses and stale reply rejection.
"""
from teacher_q31 import BOOT, BOXES, cases, roi_cases, reference, check_bytes
import os
import struct
import sys
import zlib
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_INSN_INVALID
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR,
)

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

SLA_BASE = 0x10020000
SLA_CAVE = 0x10888278
SLA_ARENA = 0xC4C00000
SLA_CH_OBJ = 0xC4C00000
SLA_STATE = 0xC4C0D000
SLA_MOD_BASE = 0xC4C10000
SLA_SCRATCH = 0xC4C50000
STACK_TOP = 0xC4DF0000
RET_SENTINEL = 0x10000000

Z62S_IPC_CLASS = 7
Z62S_MAGIC = 0x5332365A
Z62S_OP_BASE = 0x5A363200
OP_HELLO, OP_PING, OP_PING_REPLY = Z62S_OP_BASE + 0, Z62S_OP_BASE + 1, Z62S_OP_BASE + 2
OP_LOAD_BEGIN, OP_LOAD_CHUNK, OP_LOAD_COMMIT, OP_LOAD_REPLY = Z62S_OP_BASE + 3, Z62S_OP_BASE + 4, Z62S_OP_BASE + 5, Z62S_OP_BASE + 6
OP_AI_CHUNK, OP_AI_SUBMIT, OP_AI_RESULT = Z62S_OP_BASE + 7, Z62S_OP_BASE + 8, Z62S_OP_BASE + 9
SLA_IMBS_CB_SLOT = 0xC16C9E58
SLA_IMBS_CB_STOCK = 0x100CA52B
MAS_IMBS_CB_SLOT = 0xC26AD470
MAS_IMBS_CB_STOCK = 0x103033CB


def verify_mas_live(build_dir, module, send_to_sla, sent_msgs, *, dual=False):
    import dump_symbols
    import test_z62af_unicorn as af
    import test_z62app_unicorn as mas

    stock = mas.STOCK_MAS.read_bytes()
    app = mas.parse_z62m((build_dir / "Z62APP.BIN").read_bytes())
    if not dual:
        def unexpected_ipc():
            raise AssertionError("IPC without card module")

        corrupt = bytearray(module)
        corrupt[-1] ^= 1
        bad_header = bytearray(module)
        struct.pack_into("<I", bad_header, 16, len(module))
        for invalid in (None, b"", bytes(32), bytes(corrupt), bytes(bad_header)):
            fixtures = {} if invalid is None else {"B:\\Z62SLA.BIN": invalid}
            no_card = mas.Z62Harness(stock, *app, vfs=fixtures)
            no_card.mu.mem_write(MAS_IMBS_CB_SLOT, struct.pack("<I", MAS_IMBS_CB_STOCK))
            no_card._stubs[0x1038AA6E] = unexpected_ipc
            assert no_card.boot() == 0
            no_card.step_worker(3)
            assert struct.unpack("<I", no_card.mu.mem_read(MAS_IMBS_CB_SLOT, 4))[0] == MAS_IMBS_CB_STOCK
        unavailable = mas.Z62Harness(stock, *app, vfs={"B:\\Z62SLA.BIN": module})
        unavailable.mu.mem_write(MAS_IMBS_CB_SLOT, struct.pack("<I", MAS_IMBS_CB_STOCK))
        unavailable._stubs[0x1038AA6E] = lambda: unavailable._ret(1)
        assert unavailable.boot() == 0
        unavailable.step_worker(1)
        assert struct.unpack("<I", unavailable.mu.mem_read(MAS_IMBS_CB_SLOT, 4))[0] != MAS_IMBS_CB_STOCK
        unavailable.step_worker(1, dt_ms=5001)
        assert struct.unpack("<I", unavailable.mu.mem_read(MAS_IMBS_CB_SLOT, 4))[0] != MAS_IMBS_CB_STOCK
        unavailable.step_worker(1, dt_ms=3000)
        assert struct.unpack("<I", unavailable.mu.mem_read(MAS_IMBS_CB_SLOT, 4))[0] == MAS_IMBS_CB_STOCK
        assert not unavailable.faults
    h = mas.Z62Harness(stock, *app, vfs={"B:\\Z62SLA.BIN": module,
                                        "B:\\Z62AF.CFG": b"inject=0\n" if dual else b"inject=0\ndual_e6=0\n"})
    scene = af.setup_af_live_env(h, stock)
    h.mu.mem_write(MAS_IMBS_CB_SLOT, struct.pack("<I", MAS_IMBS_CB_STOCK))
    pending = []

    def ipc_send():
        cls, op, size, payload = [h.mu.reg_read(reg) for reg in (
            UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
        assert cls == Z62S_IPC_CLASS
        pending.append((op, bytes(h.mu.mem_read(payload, size)) if size else b""))
        h._ret(1)

    h._stubs[0x1038AA6E] = ipc_send  # Transport boundary between the two Unicorn CPUs.
    msg = mas.SCRATCH + 0x74000

    expected_sla_gate = None

    def pump(*, drop_result=False):
        nonlocal expected_sla_gate
        replies = []
        for op, payload in pending:
            sent_msgs.clear()
            send_to_sla(op, payload)
            replies.extend(sent_msgs)
        pending.clear()
        for cls, op, payload in replies:
            if op == OP_AI_RESULT and not drop_result:
                seq, status, xy0, xy1, gate, _, _ = struct.unpack("<IIIIiII", payload)
                assert status in (af.AF_EMPTY, af.AF_HIT)
                if seq == 7:
                    assert (status, gate, xy0, xy1) == (af.AF_HIT, 49836, 93 | (50 << 16), 119 | (69 << 16))
                if seq == 8:
                    expected_sla_gate = gate
            if drop_result and op == OP_AI_RESULT:
                # A packet with the wrong frame sequence must not complete the job.
                seq, = struct.unpack_from("<I", payload)
                payload = struct.pack("<I", seq + 1) + payload[4:]
            callback, = struct.unpack("<I", h.mu.mem_read(MAS_IMBS_CB_SLOT, 4))
            h.mu.mem_write(msg, struct.pack("<IBBH", op, cls, 0, len(payload)) + payload)
            h.call(callback, 0, msg)

    assert h.boot() == 0
    dump_symbols.build(dump_symbols._default_src())
    af.MODULE_SYMBOLS = dump_symbols.symbols()
    mas_state = mas.LOAD_ADDR + af.MODULE_SYMBOLS["z62s_mas"]
    boot_chunks = []
    for _ in range(60):  # PING, paced load, and paced protocol self-test.
        h.step_worker(1)
        assert len(pending) <= 17, "Boot worker exceeded the per-turn packet budget"
        assert sum(op in (OP_LOAD_CHUNK, OP_AI_CHUNK) for op, _ in pending) <= 16
        sizes = [len(payload) - 8 for op, payload in pending if op == OP_AI_CHUNK]
        if sizes:
            boot_chunks.append(sizes)
        pump()
        armed, _, _, _, jobs_done = struct.unpack("<5I", h.mu.mem_read(mas_state + 12, 20))
        if armed == 1 and jobs_done == 1:
            break
    else:
        raise AssertionError(f"Boot timed out after 60 turns: {armed=}, {jobs_done=}")
    assert boot_chunks == [[240]*16, [240]*5 + [144]]
    af.request_af(h, 2)
    _, state = af.run_af_until_done(h, max_steps=4)
    assert state["status"] == af.AF_MISSING
    merge, = struct.unpack("<I", h.mu.mem_read(af.LV_MERGE_SLOTS[2], 4))
    telem, = struct.unpack("<I", h.mu.mem_read(mas.TELEM + 40, 4))
    health, = struct.unpack("<I", h.mu.mem_read(telem + 36, 4))

    if dual:
        h.step_af_worker(1, dt_ms=5)
        assert af.read_af_live(h)["frame_state"] == 1
        scene["populate_native_face"]()
        h.call(merge, scene["job"])
        for layer in (3, 10):
            h.step_af_worker(1, dt_ms=5)
            assert struct.unpack("<2I", h.mu.mem_read(health + 32, 8)) == (5 if layer < 10 else 6, layer)
            assert not pending and af.read_af_live(h)["frame_state"] == 0
        h.step_af_worker(1, dt_ms=5)
        assert sum(op == OP_AI_CHUNK for op, _ in pending) == 22
        assert len(pending) == 23
        assert struct.unpack_from("<ii",pending[-1][1],12) == (16384,-16384)
        op, sub = pending[-1]
        assert op == OP_AI_SUBMIT and struct.unpack_from("<I", sub, 36)[0] == SPLIT | CENTER
        assert af.read_af_live(h)["frame_state"] == 1
        # Delay delivery until the second frame has already completed layers 0..2.
        scene["populate_native_face"]()
        h.call(merge, scene["job"])
        h.step_af_worker(1, dt_ms=5)
        assert struct.unpack("<2I", h.mu.mem_read(health + 32, 8)) == (5, 3)
        assert af.read_af_live(h)["lv_inferences"] == 0
        pump()
        h.step_af_worker(1, dt_ms=5)
        live = af.read_af_live(h)
        assert (live["lv_frames_grabbed"], live["lv_inferences"]) == (2, 1)
        assert live["lv_gate_q16"] == expected_sla_gate
        busy = mas.LOAD_ADDR + af.MODULE_SYMBOLS["ring_busy"]
        h.mu.mem_write(busy, struct.pack("<I", 1))
        h.step_af_worker(1, dt_ms=5)
        assert not pending and not h.faults
        assert struct.unpack("<2I", h.mu.mem_read(health + 32, 8)) == (0, 0)
        h.mu.mem_write(busy, bytes(4))
        # Keep the pipeline busy for another 14 replies, then deliver a stale ticket.
        for captured in range(2, 17):
            h.step_af_worker(1, dt_ms=5)
            assert af.read_af_live(h)["frame_state"] == 1
            scene["populate_native_face"]()
            h.call(merge, scene["job"])
            assert not pending
            for expected in (0, 0, 22):
                h.step_af_worker(1, dt_ms=5)
                assert sum(op == OP_AI_CHUNK for op, _ in pending) == expected
                assert len(pending) <= 23
                pump(drop_result=captured == 16)
            h.step_af_worker(1, dt_ms=5)
            assert af.read_af_live(h)["lv_inferences"] == min(captured, 15)
        h.step_af_worker(1, dt_ms=501)
        assert struct.unpack("<2I", h.mu.mem_read(health + 56, 8)) == (15, 1)
        assert struct.unpack("<I", h.mu.mem_read(MAS_IMBS_CB_SLOT, 4))[0] == MAS_IMBS_CB_STOCK
        print("PASS  T_S5 overlap, 22 chunks, burst reset, 15 replies, stale ticket rejected")

    # Both disabled split and a timed-out pipeline must take a fresh local V32 frame.
    before = af.read_af_live(h)["lv_inferences"]
    # V32 requests a frame only after seeing a new FDSV callback.
    scene["populate_native_face"]()
    h.call(merge, scene["job"])
    supplied = False
    for _ in range(400):
        if not supplied and af.read_af_live(h)["frame_state"] == 1:
            scene["populate_native_face"]()
            h.call(merge, scene["job"])
            supplied = True
        h.step_af_worker(1, dt_ms=5)
        assert not pending and not h.faults
        if af.read_af_live(h)["lv_inferences"] == before + 1:
            break
    else:
        raise AssertionError("local V32 frame did not complete")
    assert supplied
    assert struct.unpack("<2I", h.mu.mem_read(health + 56, 8)) == ((15, 1) if dual else (0, 0))
    print("PASS  fresh V32 fallback" if dual else "PASS  dual_e6=0 local V32 without frame IPC")


SPLIT, PRIOR, CENTER = 2, 4, 8
P3 = SLA_SCRATCH + 64 + 6912 + 38016
P4 = (P3 + 9*216 + 63) & ~63


def upload(send_to_sla, seq, frame):
    for off in range(0, len(frame), 240):
        piece = frame[off:off+240]
        send_to_sla(OP_AI_CHUNK, struct.pack("<IHH", seq, off, len(piece)) + piece)


def verify_bench(mu, send_to_sla, sent_msgs, front):
    boxes = BOXES[1:5]
    for seq, (idx, mode, ev, frame) in enumerate(cases(), 1000):
        expected, heads, gate = reference(frame)
        h3 = front(frame)
        check_bytes(h3, expected)
        sent_msgs.clear()
        upload(send_to_sla, seq, h3)
        submit = struct.pack("<IIiiiiiIII", seq, mode, 81000, -39322 if mode==3 else 16384,
                             0 if mode==3 else -16384, 0, 0, 1, 25 if mode==3 else 45,
                             CENTER | SPLIT | int(mode==3))
        send_to_sla(OP_AI_SUBMIT, submit, limit=14_999_999)
        assert len(sent_msgs) == 1 and sent_msgs[0][:2] == (Z62S_IPC_CLASS, OP_AI_RESULT)
        result = struct.unpack("<IIIIiII", sent_msgs[0][2])
        a, b = result[2:4]
        assert result[:2] == (seq, 5) and result[4] == gate, result
        assert (a & 65535, a >> 16, b & 65535, b >> 16) == boxes[seq-1000], result
        check_bytes(mu.mem_read(P3, 9*216) + mu.mem_read(P4, 9*54), heads)
        print(f"PASS  MAS <4M, SLA <15M bench_v1[{idx}] EV={ev} h3/P3/P4 max_diff=0")


def verify_split(build_dir, mu, send_to_sla, sent_msgs):
    import build_z62s
    import dump_symbols
    import test_z62app_unicorn as mas

    # verify_mas_live built this ELF with production flags. Require exact binary identity.
    raw = (build_dir / "Z62APP.BIN").read_bytes()
    assert dump_symbols.bm.from_elf(dump_symbols.ELF.read_bytes())[0] == raw
    build_z62s.verify_thumb(dump_symbols.ELF)
    symbols = dump_symbols.symbols()
    image, bss, _, relocs = mas.parse_z62m(raw)
    body = bytearray(image + bytes(bss))
    for off in relocs:
        ptr, = struct.unpack_from("<I", body, off)
        struct.pack_into("<I", body, off, mas.LOAD_ADDR + ptr)
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
    cpu.mem_map(mas.LOAD_ADDR, (len(body) + 4095) & ~4095)
    cpu.mem_write(mas.LOAD_ADDR, bytes(body))
    cpu.mem_map(mas.STACK - 65536, 65536)
    cpu.mem_map(mas.RET, 4096)
    focus = mas.LOAD_ADDR + symbols["af_planes"]
    entry = mas.LOAD_ADDR + symbols["v35_mas_front_run_slice"]
    h3 = mas.LOAD_ADDR + symbols["v35_front_h3"]

    def front(frame):
        cpu.mem_write(focus, frame)
        cpu.reg_write(UC_ARM_REG_SP, mas.STACK)
        cpu.reg_write(UC_ARM_REG_LR, mas.RET | 1)
        cpu.reg_write(UC_ARM_REG_R0, focus)
        cpu.reg_write(UC_ARM_REG_R1, 0)
        cpu.reg_write(UC_ARM_REG_R2, 10)
        cpu.emu_start(entry | 1, mas.RET, count=3_999_999)
        assert cpu.reg_read(UC_ARM_REG_PC) == mas.RET, "MAS exceeded frontend budget"
        return bytes(cpu.mem_read(h3, 5184))

    verify_bench(mu, send_to_sla, sent_msgs, front)
    for seq,(label,frame,box,crop) in enumerate(roi_cases(),1100):
        cpu.mem_write(focus,frame)
        cpu.reg_write(UC_ARM_REG_SP,mas.STACK)
        cpu.reg_write(UC_ARM_REG_LR,mas.RET | 1)
        cpu.reg_write(UC_ARM_REG_R0,box[0] | box[1]<<16)
        cpu.reg_write(UC_ARM_REG_R1,box[2] | box[3]<<16)
        cpu.emu_start((mas.LOAD_ADDR+symbols["extract_roi_crop"])|1,mas.RET,count=100_000)
        assert cpu.reg_read(UC_ARM_REG_PC)==mas.RET
        actual=bytes(cpu.mem_read(mas.LOAD_ADDR+symbols["af_roi_bgr"],6912))
        check_bytes(actual,crop)
        _,heads,gate=reference(crop)
        upload(send_to_sla,seq,actual)
        box=BOXES[seq-1100+5]
        for mode,flags in ((1,16),(3,18),(3,2),(3,16)):
            sent_msgs.clear()
            msg=struct.pack("<IIiiiiiIII",seq,mode,0,16384,0,0,0,1,72,flags)
            send_to_sla(OP_AI_SUBMIT,msg,limit=2_999_999)
            assert len(sent_msgs)==1
            ticket,status,a,b,g,_,_=struct.unpack("<IIIIiII",sent_msgs[0][2])
            assert ticket==seq and status==((5 if box else 4) if (mode,flags)==(3,16) else 6)
        assert g==gate and (a&65535,a>>16,b&65535,b>>16)==(box or (0,0,0,0))
        check_bytes(mu.mem_read(P3,81),heads)
        print(f"PASS  SLA <3M {label} 29 chunks crop/head max_diff=0")


def verify_selection(mu, send_to_sla, sent_msgs):
    # Supply controlled CHW logits at the first head read after inference.
    # All gating, lookup tables, geometry and selection run in Z62SLA.BIN.
    seq = 1200

    def select(mode, flags, candidates, prior=0, threshold=0):
        nonlocal seq
        seq += 1
        heads = {8: bytearray(216*9), 16: bytearray(54*9)}
        for stride, gx, gy, obj, dx, height in candidates:
            cells = len(heads[stride]) // 9
            p = gy * (144 // stride) + gx
            for ch, v in ((0, dx), (3, height), (4, obj), (4 + mode, 32)):
                heads[stride][ch*cells + p] = v & 255
        injected = False

        def inject(uc, access, addr, size, value, data):
            nonlocal injected
            if not injected:
                injected = True
                uc.mem_write(P3, bytes(heads[8]))
                uc.mem_write(P4, bytes(heads[16]))

        sent_msgs.clear()
        upload(send_to_sla, seq, bytes(5184))
        msg = struct.pack("<IIiiiiiIII", seq, mode, prior, threshold, 0, 0, 0, 1, 0, SPLIT | flags)
        handle = mu.hook_add(UC_HOOK_MEM_READ, inject, begin=P3, end=P4 + 54*9 - 1)
        try:
            send_to_sla(OP_AI_SUBMIT, msg, limit=14_999_999)
        finally:
            mu.hook_del(handle)
        assert injected and len(sent_msgs) == 1 and sent_msgs[0][:2] == (7, OP_AI_RESULT)
        ticket, status, a, b, gate, _, _ = struct.unpack("<IIIIiII", sent_msgs[0][2])
        assert ticket == seq and status in (4, 5) and gate == 0
        return None if status == 4 else ((a & 65535) + (b & 65535)) // 2

    left = (8, 3, 5, 10, 0, 0)
    right = (8, 14, 5, 15, 0, 0)
    prior = 28 | (44 << 8) | (20 << 16)
    assert select(2, 0, [left, right]) == 116
    assert select(2, PRIOR | CENTER, [left, right], prior) == 28
    assert select(2, PRIOR, [left, (8, 14, 5, 30, 0, 0)], prior) == 116
    assert select(2, PRIOR, [left], prior, 10*3028) is None
    border = (8, 0, 5, 6, -100, 44)
    assert select(3, 0, [border]) < 4
    assert select(3, CENTER, [border]) is None
    assert select(3, CENTER, [(8, 0, 5, 10, -100, 44)]) < 4
    # Equidistant centres. P4 wins by raw logit, P3 wins with the fine-grid bonus.
    pair = [(8, 8, 5, 10, 0, 0), (16, 4, 3, 13, 0, 0)]
    assert select(3, 0, pair) == 72
    assert select(3, CENTER, pair) == 68
    print("PASS  T_S6 sticky prior, switch, raw threshold, Bird-Eye border and P3 preference")


def run_test():
    build_dir = os.environ.get("Z62S_TEST_DIR")
    sla_rom = ((Path(build_dir) if build_dir else HERE) / "eg1850_sla_01700_z62s_qemu.bin").read_bytes()
    z62sla = ((Path(build_dir) if build_dir else ROOT / "dist" / "precapture") / "Z62SLA.BIN").read_bytes()
    hdr = struct.unpack_from("<8I", z62sla, 0)
    assert hdr[:3] == (Z62S_MAGIC, 3, SLA_MOD_BASE) and hdr[4] == 0 and len(z62sla) <= 196608
    mod_img = z62sla[32:]
    assert len(mod_img) == hdr[3]
    assert (zlib.crc32(mod_img) & 0xFFFFFFFF) == hdr[5]

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)

    # A9 models without the optional physical timer can trap MRRC CNTPCT.
    # Only the elapsed-time field is unavailable there. Never skip DSP faults.
    def missing_counter(uc, _):
        pc = uc.reg_read(UC_ARM_REG_PC)
        if not SLA_MOD_BASE <= pc < SLA_MOD_BASE + len(mod_img):
            return False
        lo, hi = struct.unpack("<HH", uc.mem_read(pc, 4))
        if lo & 0xfff0 != 0xec50 or hi & 0xfff != 0xf0e:
            return False
        uc.reg_write(UC_ARM_REG_R0 + (hi >> 12), 0)
        uc.reg_write(UC_ARM_REG_R0 + (lo & 15), 0)
        uc.reg_write(UC_ARM_REG_PC, (pc + 4) | 1)
        return True

    mu.hook_add(UC_HOOK_INSN_INVALID, missing_counter)
    # Map sentinel, SLA ROM (aligned 0x10000000..0x10900000), and SLA RAM arena (0xC4C00000..0xC4E00000)
    mu.mem_map(0x10000000, 0x00900000)
    mu.mem_write(SLA_BASE, sla_rom)
    mu.mem_map(0xC16C0000, 0x00020000)  # IMBS RAM callback slot 0xC16C9E58
    mu.mem_write(SLA_IMBS_CB_SLOT, struct.pack("<I", SLA_IMBS_CB_STOCK))
    mu.mem_map(0xC4C00000, 0x00200000)  # 2 MiB: state + mod + scratch + stack

    events = []
    sent_msgs = []
    # Stubbed ROM entry addresses (verified from eg1850_sla_01700 disassembly)
    STUBS = {
        0x10067754: ("ipc_task_create", True),
        0x100677B4: ("ipc_register", True),
        0x100677DE: ("ipc_start", True),
        0x100677E2: ("ipc_send", True),
        0x10039794: ("dcache_clean", False),
        0x100396D8: ("icache_inv_all", False),
    }
    for stub_addr, (_, is_thumb) in STUBS.items():
        mu.mem_write(stub_addr, struct.pack("<H", 0x4770) if is_thumb else struct.pack("<I", 0xE12FFF1E))

    def hook_code(uc, addr, size, user_data):
        info = STUBS.get(addr)
        if not info:
            return
        name, _ = info
        r0 = uc.reg_read(UC_ARM_REG_R0)
        r1 = uc.reg_read(UC_ARM_REG_R1)
        r2 = uc.reg_read(UC_ARM_REG_R2)
        r3 = uc.reg_read(UC_ARM_REG_R3)
        events.append((name, r0, r1, r2, r3))
        if name == "ipc_send":
            payload = bytes(uc.mem_read(r3, r2)) if r2 > 0 else b""
            sent_msgs.append((r0, r1, payload))

    for stub_addr in STUBS:
        mu.hook_add(UC_HOOK_CODE, hook_code, begin=stub_addr, end=stub_addr + 1)

    def call_thumb(fn_addr, r0=0, r1=0, limit=0):
        # Work around Unicorn 2.1.4 TCG TB-cache bug across `ittt eq` at 0x108884a6
        # (after Z=1 path runs, reusing the TB on Z=0 skips `add sp, #0x14` at 0x10888414).
        mu.ctl_remove_cache(0x10888400, 0x10888500)
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, RET_SENTINEL | 1)
        mu.reg_write(UC_ARM_REG_R0, r0)
        mu.reg_write(UC_ARM_REG_R1, r1)
        mu.emu_start(fn_addr | 1, RET_SENTINEL, count=limit)
        assert mu.reg_read(UC_ARM_REG_PC) == RET_SENTINEL, f"did not return within {limit} instructions"

    MSG_BUF = 0xC4DF8000
    callback_writes = []
    state_writes = []
    mu.hook_add(UC_HOOK_MEM_WRITE, lambda uc, access, a, n, v, _: callback_writes.append((a, v)),
                begin=SLA_IMBS_CB_SLOT, end=SLA_IMBS_CB_SLOT + 3)
    mu.hook_add(UC_HOOK_MEM_WRITE, lambda uc, access, a, n, v, _: state_writes.append((a, v)),
                begin=SLA_STATE, end=SLA_STATE + 51)

    def reject_rom_write(uc, access, address, size, value, _):
        raise AssertionError(f"runtime ROM write {address:#x}")

    mu.hook_add(UC_HOOK_MEM_WRITE, reject_rom_write, begin=SLA_BASE, end=0x1251ffff)

    def send_to_sla(op, payload, limit=0):
        mu.mem_write(MSG_BUF, struct.pack("<IBBH", op, Z62S_IPC_CLASS, 0, len(payload)) + payload)
        call_thumb(SLA_IMBS_CB_STOCK, 0x42070001, MSG_BUF, limit)

    # ---- Test 1: unchanged boot call, no runtime hook, no state writes before valid PING ----
    stock_sla = (ROOT / "all_modules/Z6_2_0170/eg1850_sla_01700").read_bytes()
    boot_off = 0x10135ADC - SLA_BASE
    assert sla_rom[boot_off:boot_off + 4] == stock_sla[boot_off:boot_off + 4]
    # Original context guard must reject even an unmapped message pointer.
    call_thumb(SLA_IMBS_CB_STOCK, SLA_CH_OBJ, 0x01000000)
    send_to_sla(0x1234, bytes(12))
    send_to_sla(OP_LOAD_BEGIN, bytes(16))
    send_to_sla(OP_PING, b"")
    invalid = bytearray(z62sla[:32])
    struct.pack_into("<I", invalid, 4, hdr[1] - 1)
    send_to_sla(OP_PING, invalid)
    assert bytes(mu.mem_read(SLA_STATE, 52)) == bytes(52)
    assert not sent_msgs and not callback_writes and not state_writes
    send_to_sla(OP_PING, z62sla[:32])
    assert len(sent_msgs) == 1 and sent_msgs[0][1] == OP_PING_REPLY
    assert not callback_writes
    assert struct.unpack("<I", mu.mem_read(SLA_IMBS_CB_SLOT, 4))[0] == SLA_IMBS_CB_STOCK
    print("PASS  T_S1 cold fallback: stock STLFMT, zero RAM hooks/state writes/packets before valid handshake")

    # ---- Test 2: Stream Z62SLA.BIN via OP_LOAD_BEGIN/CHUNK/COMMIT ----
    sent_msgs.clear()
    events.clear()
    send_to_sla(OP_LOAD_BEGIN, struct.pack("<4I", len(mod_img), hdr[5], hdr[4], hdr[1] - 1))
    assert struct.unpack("<I", sent_msgs[-1][2][:4])[0] == 1
    sent_msgs.clear()
    send_to_sla(OP_LOAD_BEGIN, struct.pack("<4I", len(mod_img), hdr[5], hdr[4], hdr[1]))
    assert len(sent_msgs) == 1 and sent_msgs[0][1] == OP_LOAD_REPLY
    rep0 = struct.unpack("<4I", sent_msgs[0][2])
    assert rep0[0] == 0 and rep0[2] == SLA_MOD_BASE
    send_to_sla(OP_LOAD_COMMIT, b"")
    assert struct.unpack("<I", sent_msgs[-1][2][:4])[0] == 2
    assert struct.unpack("<I", mu.mem_read(SLA_STATE + 12, 4))[0] == 0
    send_to_sla(OP_LOAD_BEGIN, struct.pack("<4I", len(mod_img), hdr[5], hdr[4], hdr[1]))

    chunks = 0
    for off in range(0, len(mod_img), 240):
        piece = mod_img[off:off + 240]
        send_to_sla(OP_LOAD_CHUNK, struct.pack("<II", off, len(piece)) + piece)
        chunks += 1

    sent_msgs.clear()
    events.clear()
    send_to_sla(OP_LOAD_COMMIT, b"")
    ev_names = [e[0] for e in events]
    assert "dcache_clean" in ev_names and "icache_inv_all" in ev_names, f"missing cache flush: {ev_names}"
    assert len(sent_msgs) == 1 and sent_msgs[0][1] == OP_LOAD_REPLY
    rep1 = struct.unpack("<4I", sent_msgs[0][2])
    assert rep1[0] == 0 and rep1[1] == hdr[5], f"CRC fail: {rep1}"
    armed = struct.unpack("<I", mu.mem_read(SLA_STATE + 12, 4))[0]
    assert armed == 1
    print(f"PASS  T_S2  Streamed Z62SLA.BIN ({len(mod_img)} B in {chunks} chunks): CRC=0x{rep1[1]:08X} cache_flushed=True armed=1")

    # Cold boot sends h3 directly, using the exact MAS test pattern.
    # Simulate the student cache surviving a restart.
    mu.mem_write(SLA_SCRATCH + 8, struct.pack("<I", Z62S_MAGIC))
    frame_bytes, expected_heads, expected_gate = reference()
    assert frame_bytes == BOOT
    fchunks = 0
    for off in range(0, len(frame_bytes), 240):
        piece = frame_bytes[off:off + 240]
        send_to_sla(OP_AI_CHUNK, struct.pack("<IHH", 7, off, len(piece)) + piece)
        fchunks += 1

    sent_msgs.clear()
    # Aircraft, permissive thresholds, max area 45%.
    submit = struct.pack("<IIiiiiiIII", 7, 1, -1000000, -1000000, -1000000, 0, 0, 1, 45, SPLIT)
    assert fchunks == 22
    send_to_sla(OP_AI_SUBMIT, submit, limit=14_999_999)
    assert len(sent_msgs) == 1 and sent_msgs[0][0] == Z62S_IPC_CLASS and sent_msgs[0][1] == OP_AI_RESULT
    res = struct.unpack("<IIIIiII", sent_msgs[0][2])
    seq, status, xy0, xy1, gate_q16, sla_us, sla_cpu = res
    assert (seq, status, xy0, xy1) == (7, 5, 93 | (50 << 16), 119 | (69 << 16)), res
    assert gate_q16 == expected_gate == 49836, res
    check_bytes(mu.mem_read(P3, 9*216) + mu.mem_read(P4, 9*54), expected_heads)
    send_to_sla(OP_AI_SUBMIT, submit)
    assert struct.unpack("<II", sent_msgs[-1][2][:8]) == (7, 6)
    # v3 does not imply raw-frame support in this worker.
    upload(send_to_sla, 7, frame_bytes)
    send_to_sla(OP_AI_SUBMIT, submit[:-4] + bytes(4))
    assert struct.unpack("<II", sent_msgs[-1][2][:8]) == (7, 6)
    # A frame with a missing middle chunk cannot reach inference.
    for off in range(0, len(frame_bytes), 240):
        if off == 240:
            continue
        piece = frame_bytes[off:off + 240]
        send_to_sla(OP_AI_CHUNK, struct.pack("<IHH", 8, off, len(piece)) + piece)
    incomplete_submit = bytearray(submit)
    struct.pack_into("<I", incomplete_submit, 0, 8)
    send_to_sla(OP_AI_SUBMIT, incomplete_submit)
    assert struct.unpack("<II", sent_msgs[-1][2][:8]) == (8, 6)
    send_to_sla(OP_PING, z62sla[:32])
    assert struct.unpack("<I", mu.mem_read(SLA_STATE + 12, 4))[0] == 1
    x0, y0 = xy0 & 0xFFFF, xy0 >> 16
    x1, y1 = xy1 & 0xFFFF, xy1 >> 16
    print(f"PASS  T_S3  SLA 40-layer V36 ok ({fchunks} chunks): seq={seq} status={status} gate_q16={gate_q16} box=({x0},{y0})-({x1},{y1})")
    verify_mas_live(Path(build_dir) if build_dir else ROOT / "dist/precapture", z62sla, send_to_sla, sent_msgs)
    verify_split(Path(build_dir) if build_dir else ROOT / "dist/precapture", mu, send_to_sla, sent_msgs)
    verify_mas_live(Path(build_dir) if build_dir else ROOT / "dist/precapture", z62sla,
                    send_to_sla, sent_msgs, dual=True)
    verify_selection(mu, send_to_sla, sent_msgs)
    assert not callback_writes
    print("\nALL 6 Z62S SLA UNICORN SUITES PASS")


if __name__ == "__main__":
    run_test()
