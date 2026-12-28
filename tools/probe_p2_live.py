"""Read P2 camera telemetry using ptp_read.Link and vendor read command 0xF032."""
from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT / "work/ptpread"))
sys.path.insert(0, str(ROOT / "work/z6ii_precapture"))
import ptp_read as P
from probe_live_z62 import SLOTS


def words(link, address, count):
    raw = link.read_mem(address, count * 4)
    if len(raw) != count * 4:
        raise RuntimeError("short read")
    return list(struct.unpack(f"<{count}I", raw))


def snapshot(link, stage):
    anchor = words(link, 0xC18AEDB0, 4)
    state_ptr = anchor[2]
    if not 0xC1800000 <= state_ptr <= 0xC8000000 - 48 or anchor[3] != ~state_ptr & 0xffffffff:
        raise RuntimeError("sdhost anchor is invalid")
    loader = words(link, state_ptr, 12)
    pre = words(link, 0xC5EFFE80, 16)
    burst = words(link, 0xC5EFFEC0, 16)
    imbs = words(link, 0xC26AD470, 1)[0]
    result = dict(loader_status=loader[10], loader_result=loader[11],
                  mas_imbs_callback=f"0x{imbs:08x}")
    if stage == "stock":
        slots = {name: words(link, address, 1)[0] == native for name, address, native in SLOTS}
        result.update(stock_slots=slots, pre_module_present=pre[0] == 0x5043365a,
                      burst_module_present=burst[0] == 0x5242365a)
        result["ok"] = (loader[10] in (1, 2) and imbs == 0x103033cb and all(slots.values())
                        and pre[0] != 0x5043365a and burst[0] != 0x5242365a)
        return result
    if loader[10] != 11 or loader[11] or pre[0] != 0x5043365a or burst[0] != 0x5242365a:
        raise RuntimeError("Z62APP is not loaded normally")
    low, size = loader[8], loader[9]
    high = low + size
    if not 0xC1800000 <= low < high <= 0xC8000000:
        raise RuntimeError("loader module bounds are invalid")

    def module_words(pointer, count):
        if pointer % 4 or not low <= pointer <= high - count * 4:
            raise RuntimeError(f"telemetry pointer outside loaded module: {pointer:#x}")
        return words(link, pointer, count)

    profile = module_words(burst[7], 52)
    mas = module_words(profile[51], 16)
    af_stats = module_words(pre[10], 10)
    replay = module_words(af_stats[7], 10)
    live = module_words(replay[9], 48)
    health = module_words(af_stats[9], 19)
    if (mas[0], replay[0], live[0], health[0]) != (0x4d53365a, 0x31524641, 0x314c4641, 0x31484641):
        raise RuntimeError("P2 telemetry magic mismatch")
    trace = None
    trace_ptr = health[18]
    if trace_ptr and 0xC1800000 <= trace_ptr <= 0xC8000000 - 41 * 4:
        tr = module_words(trace_ptr, 41)
        if tr[0] == 0x31544641:
            def s32(v):
                return struct.unpack("<i", struct.pack("<I", v))[0]

            def xy(v):
                return [v & 65535, v >> 16]

            trace = dict(
                seq=tr[2], request=tr[3], mode=tr[4],
                capture_ms=tr[5], result_ms=tr[6], dur_ms=tr[7],
                input_kind=tr[8], input_w=tr[9], input_h=tr[10],
                src=tr[11], status=tr[12], gate_q16=s32(tr[13]),
                obj_q16=s32(tr[14]), cls_q16=s32(tr[15]), area_pct=tr[16],
                model_xy=[xy(tr[17]), xy(tr[18])],
                canon_xy=[xy(tr[19]), xy(tr[20])],
                tight_xy=[xy(tr[21]), xy(tr[22])],
                merge=dict(seq=tr[23], w=tr[24], h=tr[25], cx=tr[26], cy=tr[27], bw=tr[28], bh=tr[29]),
                pub=dict(seq=tr[30], x0=tr[31], y0=tr[32], bw=tr[33], bh=tr[34]),
                disp=dict(seq=tr[35], req=tr[36], x=tr[37], y=tr[38], w=tr[39], h=tr[40]),
            )
    result.update(
        precapture_status=pre[1], burst_status=burst[1], burst_probe=burst[2],
        installed=mas[1], sla_ready=mas[2], sla_armed=mas[3], load_err=mas[4],
        sla_cpu_local=mas[5], protocol_v3_handshake=bool(mas[2]),
        jobs_sent=mas[6], jobs_done=mas[7], last_seq=mas[8], last_status=mas[9],
        gate_q16=struct.unpack("<i", struct.pack("<I", mas[12]))[0],
        sla_us=mas[13], in_flight=mas[14], result_seq=mas[15],
        af_mode=health[7] & 7, worker_steps=health[2], worker_cpu_encoded=health[3],
        frame_timeouts=health[6], worker_phase=health[8],
        sla_frames=health[14], sla_fallbacks=health[15],
        fdsv_calls=live[4], grabbed=live[35], inferences=live[36], hits=live[37],
        last_ms=live[38], box_valid=live[40], box_xy0=live[42], box_xy1=live[43],
        injected_count=live[46], cfg_status=(live[1] >> 16) & 255,
        input_stride=live[22] & 65535, input_height=live[22] >> 16,
        injected_center=[live[44] & 65535, live[44] >> 16],
        injected_size=[live[45] & 65535, live[45] >> 16],
        trace=trace,
        telemetry_addresses=dict(z6sm=f"0x{profile[51]:08x}", afl1=f"0x{replay[9]:08x}",
                                 afh1=f"0x{af_stats[9]:08x}",
                                 aft1=f"0x{trace_ptr:08x}" if trace_ptr else None))
    result["ok"] = (pre[1] == burst[1] == mas[4] == 0 and burst[2] == 3
                    and mas[1:4] == [1, 1, 1] and mas[7] >= 1 and mas[9] in (4, 5))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=("stock", "handshake", "live"), required=True)
    parser.add_argument("--samples", type=int, default=1)
    parser.add_argument("--interval", type=float, default=1)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.samples < 1 or args.interval < 0.5 or (args.stage == "live" and args.samples < 2):
        parser.error("samples >= 1, interval >= 0.5, live samples >= 2 required")
    dev, incoming, outgoing = P.open_usb(None, 6000)
    link = P.Link(dev, incoming, outgoing, 6000)
    observations = []
    try:
        link.open_session(reuse=True)
        try:
            for i in range(args.samples):
                if i:
                    time.sleep(args.interval)
                reading = snapshot(link, args.stage)
                observations.append(reading)
                print(json.dumps(reading, ensure_ascii=False), flush=True)
        finally:
            link.close_session()
    finally:
        import usb.util
        usb.util.dispose_resources(dev)
    ok = all(item["ok"] for item in observations)
    delta = {}
    if args.stage == "live":
        for field in ("jobs_done", "fdsv_calls", "grabbed", "inferences", "sla_frames", "hits", "injected_count"):
            delta[field] = (observations[-1][field] - observations[0][field]) & 0xffffffff
        ok = ok and delta["sla_frames"] > 0 and delta["inferences"] > 0
    result = dict(passed=ok, stage=args.stage, transport="0x94ff/0xf032", delta=delta,
                  observations=observations)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(dict(passed=ok, delta=delta), ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
