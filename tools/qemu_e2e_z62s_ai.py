#!/usr/bin/env python3
r"""Full 4-core QEMU (MAS CPU0/1 + SLA CPU2/3) end-to-end AI Subject AF offload test.

Injects dist/precapture/Z62APP.BIN and dist/precapture/Z62SLA.BIN onto a temporary
virtual SD card, boots Z6_2_0170_sdhost.bin + eg1850_sla_01700_z62s_qemu.bin in
nikon-z62-qemu (profile='z62-dual'), and verifies the full cross-core loop:
  --absent checks that both RAM callback slots remain stock without a card worker.
  --selftest runs the production module's modulo-256 frame (seq=7, gate=49836).
  --fixture uses test_live_main.c to supply NV12 at the sampling boundary, because
  this QEMU device model does not emit FDSV callbacks. Real module AF scheduling,
  class 7 transport, SLA Q31 inference and AFL1/AFH1 result publication execute.
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import zlib
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TOOLS = ROOT / "work" / "z6ii_precapture"
sys.path.insert(0, str(ROOT / "work" / "hookpack"))
sys.path.insert(0, str(ROOT / "z62_webui"))
sys.path.insert(0, str(ROOT / "work"))

import qemu_check as qc  # noqa: E402
import console as C  # noqa: E402

BAD = re.compile(
    r"Taking exception|Data Abort|Prefetch Abort|undefined instruction"
    r"|PANIC|panic:|assert|qemu: fatal|HardFault",
    re.I,
)


def rd_words(m, cpu: int, addr: int, count: int) -> list[int]:
    m.hmp.cmd(f"cpu {cpu}")
    out = m.hmp.cmd(f"x/{count}wx {addr:#x}")
    return qc.parse_xp(out)


def bird_fixture(folder):
    """Five identical captures: confirmation twice, two fast tracks, reacquisition."""
    from teacher_q31 import cases
    (folder/"bird.bin").write_bytes(list(cases())[2][-1])
    source = folder/"bird.c"
    source.write_text(r"""
#define Z62S_LIVE_FIXTURE 1
#include "z62_precapture_main.c"
static const unsigned char bird[] = {
#embed "bird.bin"
};
static void z62s_live_fixture_poll(void) {
    if (!z62_burst_capture_idle() || !LOAD(z62s_mas.jobs_done)) return;
    if ((LOAD(af_replay.request)&AF_MODE_MASK)!=3u) af_replay_request(3u);
    if (af_live.lv_frames_grabbed>=5u) return;
    __atomic_add_fetch(&af_live.fdsv_calls,1u,__ATOMIC_RELAXED);
    unsigned state=AF_LV_WANT;
    if (!__atomic_compare_exchange_n(&af_live.frame_state,&state,AF_LV_FILLING,
                                     0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) return;
    af_sample=(struct af_candidate){.request=LOAD(af_replay.request),.captured_ms=tick()};
    __aeabi_memcpy(af_planes[0],bird,sizeof(bird));
    ++af_live.lv_frames_grabbed;
    STORE(af_live.frame_state,AF_LV_READY);
}
""")
    app = folder/"Z62APP.BIN"
    subprocess.run([sys.executable,str(TOOLS/"build_z6ii_module.py"),str(source),
                    "--include",str(TOOLS),"--output",str(app)],check=True)
    return app


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wall-timeout", type=float, default=180,
                        help="Maximum host seconds for the instrumented guest to complete")
    parser.add_argument("--frames", type=int, default=8, help="Required continuous LiveView offloads")
    parser.add_argument("--absent", action="store_true", help="Boot without Z62SLA.BIN and verify zero hooks")
    parser.add_argument("--missing-app", action="store_true",
                        help="Boot with neither card module and verify stock callback slots")
    parser.add_argument("--fixture", action="store_true",
                        help="Use the dedicated NV12 sampling fixture module")
    parser.add_argument("--bird-fixture", action="store_true",
                        help="Drive the full Bird-Eye cascade with five bench_v1[278] captures")
    parser.add_argument("--selftest", action="store_true",
                        help="Accept the production module's deterministic cross-core self-test")
    parser.add_argument("--out", type=Path, help="Save machine-readable gate evidence")
    parser.add_argument("--master-package", type=Path, help="Encrypted MAS host container to decode")
    parser.add_argument("--slave-image", type=Path, help="SLA module decoded from the container")
    args = parser.parse_args()
    if args.wall_timeout <= 0 or args.frames < 2:
        parser.error("--wall-timeout must be positive and --frames must be at least 2")
    if sum((args.absent, args.missing_app, args.fixture, args.bird_fixture, args.selftest)) > 1:
        parser.error("select only one of --absent, --missing-app, --fixture, --bird-fixture and --selftest")
    os.environ["Z62_GATE_STRICT"] = "1"
    os.environ.pop("Z62_GATE_TIMEOUT_MS", None)

    build_dir = os.environ.get("Z62S_TEST_DIR")
    bins = Path(build_dir) if build_dir else ROOT / "dist" / "precapture"
    app_bin = bins / ("fixture/Z62APP.BIN" if args.fixture else "Z62APP.BIN")
    sla_mod = bins / "Z62SLA.BIN"
    master_img = qc.to_mas(args.master_package or ROOT / "dist" / "precapture" / "Z6_2_0170_sdhost.bin")
    if not (args.absent or args.missing_app):
        assert sla_mod.stat().st_size <= 196608
    slave_img = args.slave_image or (Path(build_dir) if build_dir else HERE) / "eg1850_sla_01700_z62s_qemu.bin"
    src_card = ROOT / ".local" / "sdcard.raw"

    with tempfile.TemporaryDirectory(prefix="z62s-e2e-") as td:
        if args.bird_fixture:
            app_bin = bird_fixture(Path(td))
        card = Path(td) / "card.raw"
        shutil.copyfile(src_card, card)
        # Remove stale root entries in the disposable card before injecting the fixtures.
        with card.open("r+b") as disk:
            bpb = disk.read(512)
            bps, spc, reserved, fats = struct.unpack_from("<HBHB", bpb, 11)
            fat_size, = struct.unpack_from("<I", bpb, 36)
            root, = struct.unpack_from("<I", bpb, 44)
            offset = (reserved + fats * fat_size + (root - 2) * spc) * bps
            disk.seek(offset)
            directory = bytearray(disk.read(bps * spc))
            for i in range(0, len(directory), 32):
                if directory[i:i + 11] in (b"Z62APP  BIN", b"Z62SLA  BIN", b"Z62APP  CFG",
                                          b"Z62APP  CF2", b"Z62AF   CFG", b"Z62AF   FRM", b"Z62BURSTCFG"):
                    directory[i] = 0xe5
            disk.seek(offset)
            disk.write(directory)
        packed = 0x01020100  # Precapture off, Aircraft AF, 0.5 s, either trigger.
        settings = Path(td) / "Z62APP.CFG"
        record = struct.pack("<7I", 0x3143365A, 1, 1, packed, 0xfffffffe, packed ^ 0xffffffff, 0)
        settings.write_bytes(record + struct.pack("<I", zlib.crc32(record)))
        af_config = Path(td) / "Z62AF.CFG"
        af_config.write_bytes(b"live=1\ninject=0\n")
        # Inject Z62APP.BIN first (creates card from src_card), then inject Z62SLA.BIN into card
        fixtures = [] if args.missing_app else [app_bin] + ([sla_mod] if not args.absent else []) + [settings, af_config]
        for fixture in fixtures:
            subprocess.run([sys.executable, str(TOOLS / "sd_inject.py"), str(card), str(card),
                            str(fixture), fixture.name], check=True)

        m = C.Machine()
        ok = m.start(dict(
            master=str(master_img),
            slave=str(slave_img),
            controller=str(ROOT / "fw_verified" / "ex1850_012000.bi"),
            card=str(card),
            aux=qc.AUX,
            profile="z62-dual",
            main_screen=True,
            logport=False,
            clear_status=True,
        ))
        if not ok.get("ok"):
            print("START FAIL:", ok)
            return 1

        t0 = time.monotonic()
        passed = False
        guest = None
        observations = []
        try:
            while m.running() and time.monotonic() - t0 < args.wall_timeout:
                time.sleep(5)
                guest = m.guest_seconds()
                if guest is None or guest < 2.2:
                    continue

                # Read SLA Z62S state @ 0xC4C0D000
                sla_st = rd_words(m, 2, 0xC4C0D000, 12)
                sla_slot = rd_words(m, 2, 0xC16C9E58, 1)
                mas_slot = rd_words(m, 0, 0xC26AD470, 1)
                precap = rd_words(m, 0, 0xC5EFFE80, 16)
                health = []
                live = []
                if len(precap) == 16 and precap[0] == 0x5043365A:
                    af = rd_words(m, 0, precap[10], 10)
                    replay = rd_words(m, 0, af[7], 10)
                    health = rd_words(m, 0, af[9], 18)
                    live = rd_words(m, 0, replay[9], 48)
                # Read MAS Z6BR @ 0xC5EFFEC0 -> Z6B5 (z6br[7]) -> Z6B5[51] (Z6SM)
                z6br = rd_words(m, 0, 0xC5EFFEC0, 16)
                if args.missing_app and guest >= 3.0:
                    assert sla_slot == [0x100CA52B] and mas_slot == [0x103033CB]
                    assert not any(sla_st)
                    assert precap[0] != 0x5043365A and z6br[0] != 0x5242365A
                    observations.append(dict(guest=guest, sla=sla_st, sla_slot=sla_slot,
                                             mas_slot=mas_slot, precap=precap, burst=z6br))
                    passed = True
                    break
                z6sm = []
                if len(z6br) >= 8 and z6br[0] == 0x5242365A and 0xC1800000 <= z6br[7] < 0xC6100000:
                    z6b5 = rd_words(m, 0, z6br[7], 52)
                    if len(z6b5) >= 52 and 0xC1800000 <= z6b5[51] < 0xC6100000:
                        z6sm = rd_words(m, 0, z6b5[51], 16)

                sla_summary = (
                    f"SLA(magic=0x{sla_st[0]:08X} boot={sla_st[2]} armed={sla_st[3]} rx={sla_st[7]} jobs={sla_st[8]} err={sla_st[10]} cpu={sla_st[11]})"
                    if len(sla_st) >= 12 else "SLA(unavail)"
                )
                if len(z6sm) >= 16 and z6sm[0] == 0x4D53365A:
                    observations.append(dict(guest=guest, sla=sla_st, mas=z6sm, health=health,
                                             live=live, sla_slot=sla_slot, mas_slot=mas_slot))
                    gate_i32 = struct.unpack("<i", struct.pack("<I", z6sm[12]))[0]
                    mas_summary = (
                        f"MAS(inst={z6sm[1]} rdy={z6sm[2]} armed={z6sm[3]} err={z6sm[4]} sla_cpu={z6sm[5]} "
                        f"sent={z6sm[6]} done={z6sm[7]} seq={z6sm[8]} st={z6sm[9]} gate={gate_i32} sla_us={z6sm[13]})"
                    )
                    print(f"[{time.monotonic()-t0:5.1f}s guest={guest:.2f}s] {sla_summary} | {mas_summary}", flush=True)
                    if args.absent and guest >= 3.0 and z6sm[4] == 1 and not any(z6sm[1:4]) and not any(z6sm[6:8]):
                        assert sla_slot == [0x100CA52B] and mas_slot == [0x103033CB]
                        assert not any(sla_st)
                        passed = True
                        break
                    if args.selftest and z6sm[3] == 1 and z6sm[7] == 1 and z6sm[8] == 7 and gate_i32 == 49836:
                        assert z6sm[9:12] == [5, 93 | (50 << 16), 119 | (69 << 16)]
                        assert sla_slot == [0x100CA52B] and z6sm[4] == 0 and sla_st[10] == 0
                        passed = True
                        break
                    print(f"LV grabbed={live[35] if live else None} inferred={live[36] if live else None} "
                          f"health={health[14:] if health else []}", flush=True)
                    if args.bird_fixture:
                        if len(live) == 48 and live[36] == 5:
                            assert z6sm[4] == 0 and z6sm[6:8] == [9,9], z6sm
                            assert health[14:16] == [8,0], health
                            assert live[37]==4 and live[40:42]==[2,3], live
                            assert live[42:44] == [73 | 26<<16,83 | 34<<16], live
                            assert gate_i32 == 520716 and sla_st[10]==0
                            passed = True
                            break
                        continue
                    if (not args.selftest and not args.absent and z6sm[3] == 1 and z6sm[7] >= args.frames + 1 and
                        len(health) == 18 and health[14] >= args.frames and health[15] == 0 and
                        len(live) == 48 and live[36] >= args.frames):
                        assert sla_slot == [0x100CA52B]
                        assert z6sm[4] == 0 and sla_st[10] == 0
                        passed = True
                        break
                else:
                    print(f"[{time.monotonic()-t0:5.1f}s guest={guest:.2f}s] {sla_summary} | MAS(waiting Z6BR/Z6SM)", flush=True)

            log_path = Path(m.log_path)
            log = log_path.read_text(errors="replace") if log_path.exists() else ""
            bad_hits = BAD.findall(log)
            print(f"\nE2E_RESULT: passed={passed} bad_hits={len(bad_hits)} "
                  f"wall={time.monotonic()-t0:.1f}s guest={guest}")
            if args.out:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(json.dumps(dict(passed=passed and not bad_hits, bad_hits=bad_hits,
                                                   absent=args.absent, frames=args.frames, fixture=args.fixture,
                                                   bird_fixture=args.bird_fixture, selftest=args.selftest, missing_app=args.missing_app,
                                                   log=str(log_path), observations=observations), indent=2),
                                    encoding="utf-8")
            return 0 if (passed and not bad_hits) else 2
        finally:
            # Windows can hold card.raw until asynchronous process termination completes.
            proc = m.proc
            m.stop()
            if proc is not None:
                proc.wait(timeout=10)


if __name__ == "__main__":
    raise SystemExit(main())
