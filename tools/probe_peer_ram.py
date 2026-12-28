#!/usr/bin/env python3
"""Read-only PTP (0xF032 ONLY) reader for Z62APP_PEER_PROBE.BIN ('Z6PP' @ 0xC5EFFE80).

Strictly read-only (never invokes 0xF033).
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "work" / "ptpread"))
import ptp_read as P  # noqa: E402

STAGE_NAME = {
    0: "entered",
    1: "reading 0x416C9E58 (IMBS cb)",
    2: "reading 0x4144F604 (IPC table)",
    3: "reading 0x44C10000 (SLA tail heap)",
    4: "reading 0x46000000 (SLA NC exec)",
    0x100: "ALL READS COMPLETED",
}


def u32s(buf: bytes) -> tuple[int, ...]:
    return struct.unpack("<" + "I" * (len(buf) // 4), buf)


def main() -> int:
    dev, ep_in, ep_out = P.open_usb(None, 6000)
    link = P.Link(dev, ep_in, ep_out, 6000)
    try:
        link.open_session(reuse=True)
        anchor = u32s(link.read_mem(0xC18AEDB0, 16))
        print(f"SDHOST anchor @ 0xC18AEDB0: {[hex(x) for x in anchor]}")
        state_ptr = anchor[2]
        if 0xC1800000 <= state_ptr <= 0xC8000000 - 48 and anchor[3] == (~state_ptr & 0xFFFFFFFF):
            st = u32s(link.read_mem(state_ptr, 48))
            print(f"Loader state  @ 0x{state_ptr:08X}: status={st[10]} result={st[11]} mod=0x{st[8]:08X} size={st[9]}")

        w = u32s(link.read_mem(0xC5EFFE80, 64))
        magic, stage = w[0], w[1]
        if magic != 0x5050365A or w[15] != (~0x5050365A & 0xFFFFFFFF):
            print(f"\n[0xC5EFFE80] Not Z6PP telemetry (magic=0x{magic:08X}, ~magic=0x{w[15]:08X})")
            return 1

        print(f"\n[Z6PP @ 0xC5EFFE80] Peer RAM Read-Only Probe v{w[14]>>16}.{w[14]&0xFFFF}")
        print(f"  stage       : 0x{stage:X} ({STAGE_NAME.get(stage, 'unknown')})")
        print(f"  system_mode : {w[13]}")
        print(f"  0x416C9E58 (SLA 0xC16C9E58 IMBS cb) : 0x{w[2]:08X}  {'[MATCH 0x100CA52B!]' if w[2]==0x100CA52B else '[DIFF]'}")
        print(f"  0x416C9E54 / 0x416C9E5C neighbors   : 0x{w[3]:08X} / 0x{w[4]:08X}")
        print(f"  0x4144F604 (SLA IPC class 0 ptr)    : 0x{w[5]:08X}")
        print(f"  0x4144F620 (SLA IPC class 7 IMBS)   : 0x{w[6]:08X}  {'[MATCH 0xC16BD820!]' if w[6]==0xC16BD820 else ''}")
        print(f"  0x4144F624..2C (class 8 / 9 / 10)   : 0x{w[7]:08X} / 0x{w[8]:08X} / 0x{w[9]:08X}")
        print(f"  0x44C10000 (SLA 0xC4C10000 heap)    : 0x{w[10]:08X}")
        print(f"  0x46000000 (SLA 0xC6000000 NC-exec) : 0x{w[11]:08X}")
        print(f"  match_flags : 0x{w[12]:X} (bit0=IMBS_cb, bit1=IMBS_ch7, bit2=IPC_ch0)")
        if stage == 0x100 and (w[12] & 1):
            print("\nVERDICT: PASS — Master CPU can directly read live Slave DRAM via 0x40000000..0x4FFFFFFF!")
        else:
            print("\nVERDICT: INCONCLUSIVE/DIFF — Inspect values above before attempting any Peer RAM write.")
        return 0
    finally:
        try:
            link.close_session()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
