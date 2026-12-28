#!/usr/bin/env python3
"""Deterministic builder for P2 Z62S SLA host stub & SD-card B:\\Z62SLA.BIN AI worker.

Outputs:
  - work/z6ii_precapture/slave_z62s/sla_host.bin   (linked at 0x10888278, <= 16,968 B)
  - dist/precapture/Z62SLA.BIN                     (32 B Z62S hdr + flat image @ 0xC4C10000)
  - Optional --qemu-sla: QEMU-only patched eg1850_sla_01700 for nikon-z62-dual-lab
    (NEVER produces a camera flash package; obeys AGENTS.md Sideload-First Policy).
"""
import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent

SLA_BASE = 0x10020000
SLA_CAVE_ADDR = 0x10888278
SLA_CAVE_MAX = 0x1088C4C0 - SLA_CAVE_ADDR  # 16,968 B
SLA_HOOK_ADDR = 0x100CA52A  # IMBS callback prologue, verified from stock ROM

Z62S_MAGIC = 0x5332365A
Z62S_PROTO_VER = 3
Z62S_SLA_MOD_BASE = 0xC4C10000
Z62S_SLA_MOD_MAX = 196608 - 32  # MAS file buffer minus v3 header


def find_zig() -> str:
    for cand in [
        ROOT / "tools" / "zig" / "zig.exe",
        Path("C:/Users/BI/zig/zig.exe"),
        *sorted((ROOT / "tools/zig").glob("*/zig.exe")),
        shutil.which("zig"),
    ]:
        if cand and Path(cand).exists():
            return str(cand)
    raise RuntimeError("zig executable not found")


def encode_thumb_bl(pc_addr: int, target_addr: int) -> bytes:
    """Encode 32-bit Thumb-2 BL from pc_addr to target_addr (both even)."""
    diff = target_addr - (pc_addr + 4)
    if diff & 1 or not (-0x1000000 <= diff <= 0xFFFFFE):
        raise ValueError(f"BL out of range: {hex(pc_addr)} -> {hex(target_addr)} (diff={hex(diff)})")
    s = (diff >> 24) & 1
    i1 = (diff >> 23) & 1
    i2 = (diff >> 22) & 1
    j1 = (~i1 ^ s) & 1
    j2 = (~i2 ^ s) & 1
    imm10 = (diff >> 12) & 0x3FF
    imm11 = (diff >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def elf_to_flat_bin(elf_path: Path, base_addr: int) -> bytes:
    """Extract flat binary from ELF32 PT_LOAD segments starting at base_addr."""
    data = elf_path.read_bytes()
    e_phoff, e_phentsize, e_phnum = struct.unpack_from("<IHH", data, 28)[0], *struct.unpack_from("<HH", data, 42)
    segs = []
    max_end = base_addr
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_offset, p_vaddr, _, p_filesz, p_memsz, _, _ = struct.unpack_from("<8I", data, off)
        if p_type == 1 and p_filesz > 0:  # PT_LOAD
            if p_vaddr < base_addr:
                raise ValueError(f"Segment vaddr {hex(p_vaddr)} < base {hex(base_addr)}")
            segs.append((p_vaddr - base_addr, data[p_offset:p_offset + p_filesz]))
            max_end = max(max_end, p_vaddr + p_filesz)
    out = bytearray(max_end - base_addr)
    for rel, chunk in segs:
        out[rel:rel + len(chunk)] = chunk
    return bytes(out)


def verify_thumb(elf: Path) -> None:
    """ARM ELF mapping symbols separate Thumb code from literals and jump tables."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

    data = elf.read_bytes()
    shoff, = struct.unpack_from("<I", data, 32)
    size, count = struct.unpack_from("<HH", data, 46)
    sections = [struct.unpack_from("<10I", data, shoff + i*size) for i in range(count)]
    markers = {}
    for sym in sections:
        if sym[1] != 2:  # SHT_SYMTAB
            continue
        strings = sections[sym[6]][4]
        for off in range(sym[4], sym[4]+sym[5], sym[9]):
            name, addr, index = struct.unpack_from("<II6xH", data, off)
            kind = data[strings+name:strings+name+2]
            if kind in (b"$t", b"$d", b"$a"):
                markers.setdefault(index, []).append((addr, kind))
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    seen = set()
    for index, (_, _, flags, addr, offset, length, *_) in enumerate(sections):
        if not flags & 4 or not length:
            continue
        spans = sorted(markers.get(index, []))
        if not spans or spans[0][0] != addr:
            raise ValueError("Missing ARM mapping symbols")
        for (start, kind), (end, _) in zip(spans, spans[1:] + [(addr+length, None)]):
            if kind == b"$d":
                continue
            if kind != b"$t":
                raise ValueError("Expected Thumb code")
            pc = start
            for ip, width, op, args in md.disasm_lite(data[offset+start-addr:offset+end-addr], start):
                if op.startswith("v") or args.startswith(("p10,", "p11,")):
                    raise ValueError(f"VFP/NEON at {ip:#x}: {op} {args}")
                seen.add(op)
                pc += width
            if pc != end:
                raise ValueError(f"Undecoded Thumb at {pc:#x}")
    if not {"smlad", "sxtb16", "usat", "smull", "smlal", "smlabb", "smlabt", "smlatb", "smlatt"} <= seen:
        raise ValueError("Missing integer DSP kernel")
    print("Worker Thumb verification passed (integer DSP, no VFP/NEON)")


def compile_flat(zig: str, src: Path, base_addr: int, entry_sym: str) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        obj = td_p / "mod.o"
        ld = td_p / "link.ld"
        elf = td_p / "mod.elf"

        ld.write_text(
            f"ENTRY({entry_sym})\n"
            f"SECTIONS {{\n"
            f"  . = {hex(base_addr)};\n"
            f"  .text : {{ *(.text.entry) *(.text*) }}\n"
            f"  .rodata : ALIGN(4) {{ *(.rodata*) }}\n"
            f"  .data : ALIGN(4) {{ *(.data*) }}\n"
            f"  /DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) *(.comment) *(.note*) }}\n"
            f"}}\n",
            encoding="utf-8",
        )

        worker = src.name == "z62s_ai_worker.c"
        # Compile with -std=c23 for #embed support
        cmd_cc = [
            zig, "cc",
            "-target", "thumb-freestanding-eabi",
            "-mcpu=cortex_a9", "-mthumb", "-mfloat-abi=soft",
            "-O3" if worker else "-Os", "-std=c23", "-ffreestanding", "-fno-builtin",
            "-ffunction-sections", "-fdata-sections",
            "-Wall", "-Wextra",
            "-c", str(src), "-o", str(obj),
        ]
        subprocess.run(cmd_cc, check=True)

        cmd_ld = [
            zig, "ld.lld",
            "-T", str(ld),
            "--gc-sections", "--no-undefined", "--nmagic" if worker else "--oformat=binary",
            "-o", str(elf), str(obj),
        ]
        subprocess.run(cmd_ld, check=True)
        if worker:
            verify_thumb(elf)
            return elf_to_flat_bin(elf, base_addr)
        return elf.read_bytes()


def build_worker(zig, output_dir=None):
    # 2. Build SD-card Z62SLA.BIN AI worker @ 0xC4C10000
    worker_bin = compile_flat(zig, HERE / "z62s_ai_worker.c", Z62S_SLA_MOD_BASE, "z62s_worker_msg")
    if len(worker_bin) > Z62S_SLA_MOD_MAX:
        raise RuntimeError(f"Z62SLA worker ({len(worker_bin)} B) exceeds {Z62S_SLA_MOD_MAX} B")
    crc = zlib.crc32(worker_bin) & 0xFFFFFFFF
    hdr = struct.pack("<8I", Z62S_MAGIC, Z62S_PROTO_VER, Z62S_SLA_MOD_BASE, len(worker_bin), 0, crc, 0, 0)
    z62sla = hdr + worker_bin
    z62sla_out = (output_dir or ROOT / "dist" / "precapture") / "Z62SLA.BIN"
    z62sla_out.parent.mkdir(parents=True, exist_ok=True)
    z62sla_out.write_bytes(z62sla)
    print(f"Z62SLA.BIN   : {len(z62sla):6d} B  (img={len(worker_bin)} B, crc32=0x{crc:08X})  SHA256={hashlib.sha256(z62sla).hexdigest()}")

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu-sla", action="store_true",
                    help="Also build QEMU-only patched eg1850_sla_01700_z62s_qemu.bin")
    ap.add_argument("--output-dir", type=Path, help="Write all outputs to a separate directory")
    args = ap.parse_args()

    zig = find_zig()

    # 1. Build SLA host stub @ 0x10888278
    host_bin = compile_flat(zig, HERE / "sla_host.c", SLA_CAVE_ADDR, "z62s_sla_gateway")
    if len(host_bin) > SLA_CAVE_MAX:
        raise RuntimeError(f"sla_host.bin ({len(host_bin)} B) exceeds tail cave ({SLA_CAVE_MAX} B)")
    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
    host_out = (args.output_dir or HERE) / "sla_host.bin"
    if args.output_dir or not host_out.exists():
        host_out.write_bytes(host_bin)
    elif host_out.read_bytes() != host_bin:
        print("Preserving existing sla_host.bin. Rebuilt -Os host used only for QEMU.")
        print(f"Existing SLA host SHA256={hashlib.sha256(host_out.read_bytes()).hexdigest()}")
    print(f"Rebuilt sla_host.bin : {len(host_bin):6d} B  SHA256={hashlib.sha256(host_bin).hexdigest()}")

    build_worker(zig, args.output_dir)

    # 3. Optional QEMU-only SLA image
    if args.qemu_sla:
        orig_sla = bytearray((ROOT / "all_modules" / "Z6_2_0170" / "eg1850_sla_01700").read_bytes())
        hook_off = SLA_HOOK_ADDR - SLA_BASE
        expected_bl = bytes.fromhex("924a10b5")
        actual_bl = bytes(orig_sla[hook_off:hook_off + 4])
        if actual_bl != expected_bl:
            raise RuntimeError(f"SLA hook mismatch at {hex(SLA_HOOK_ADDR)}: got {actual_bl.hex()}, expected {expected_bl.hex()}")
        cave_off = SLA_CAVE_ADDR - SLA_BASE
        if any(b != 0 for b in orig_sla[cave_off:cave_off + len(host_bin)]):
            raise RuntimeError("SLA tail cave is not all-zero!")
        # B.W keeps the caller's LR. BL would destroy the callback return address.
        branch = bytearray(encode_thumb_bl(SLA_HOOK_ADDR, SLA_CAVE_ADDR))
        branch[3] &= ~0x40
        orig_sla[hook_off:hook_off + 4] = branch
        orig_sla[cave_off:cave_off + len(host_bin)] = host_bin
        qemu_out = (args.output_dir or HERE) / "eg1850_sla_01700_z62s_qemu.bin"
        qemu_out.write_bytes(orig_sla)
        print(f"QEMU SLA img : {len(orig_sla):6d} B  SHA256={hashlib.sha256(orig_sla).hexdigest()} -> {qemu_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
