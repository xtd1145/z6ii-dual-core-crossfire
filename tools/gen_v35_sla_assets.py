"""Validate V36-ABC-LL and generate compact class-7 assets with RAM expansion offsets."""
import hashlib
import json
from math import prod
import re
import struct
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEPLOY = HERE.parents[2] / "runs/v36_abc_ll/deploy_q31"


SPLIT = 10
CUT = 4316
H3 = "s3_0"


def plan(items):
    # First fit among live HWC tensors. Gate updates its last-use input in place.
    last = {name: i for i, (name, _) in enumerate(items)}
    for i, (_, d) in enumerate(items):
        for src in d["inputs"]:
            if src in last:
                last[src] = i
    live, slots, peak = {}, [], 0
    for i, (name, d) in enumerate(items):
        live = {n: span for n, span in live.items() if last[n] >= i}
        size = prod(d["shape"])
        pos = 0
        if d["op"] == "gate":
            src = d["inputs"][0]
            assert last[src] == i
            pos, end = live.pop(src)
            assert end == pos + size
        elif d["op"] == "head":
            slots.append(0)  # Dedicated CHW output buffers.
            continue
        else:
            for start, end in sorted(live.values()):
                if pos + size <= start:
                    break
                pos = (end + 3) & ~3
        live[name] = pos, pos + size
        slots.append(pos)
        peak = max(peak, pos + size)
    return slots, (peak + 63) & ~63


def pack(directory):
    def load(stage, size):
        meta = json.loads((directory / f"s{stage}_model_meta.json").read_text())
        blob = (directory / f"s{stage}_weights.bin").read_bytes()
        assert len(blob) == size and hashlib.sha256(blob).hexdigest() == meta["sha256"]
        assert sum(d.get("macs", 0) for d in meta["layers"].values()) == meta["budget"]["macs"]
        return meta, blob

    meta, raw1 = load(1, 73468)
    roi, raw2 = load(2, 38412)
    raw = raw1 + raw2
    layers = meta["layers"]
    first = list(layers.items())
    second = list(roi["layers"].items())
    items = first + second
    assert meta["split_offset"] == CUT and first[SPLIT-1][0] == meta["split_after"] == H3
    assert layers[H3]["shape"] == [24, 12, 18]
    assert len(first) == 50 and len(second) == 28
    assert second[0][1]["in_shape"] == [12, 24, 24]
    assert roi["outputs"] == [["head_reg_tower_2", "head_bias_add"]]
    assert meta["outputs"] == [[f"{h}_head_reg_tower_2", f"{h}_head_cls_tower_2"]
                               for h in ("p3", "p4")]
    parts = first[:SPLIT], first[SPLIT:], second
    assert all(d["device"] == ("MAS" if i < SPLIT else "SLA") for i, (_, d) in enumerate(items))
    assert [sum(d.get("macs", 0) for _, d in chunk) for chunk in
            (first[:3], first[3:SPLIT], parts[1], second)] == [528768, 567360, 5919408, 722480]
    (fs, fa), (bs, ba), (rs, ra) = map(plan, parts)
    for part, start, end in zip(parts, (0, CUT, 0), (CUT, len(raw1), len(raw2))):
        spans = []
        for _, d in part:
            if "kernel" not in d:
                continue
            co = d["shape"][0]
            count = co * (d["in_shape"][0] // d["groups"]) * d["kernel"]**2
            spans.extend([(d["w_off"], count), (d["b_off"], co*4), (d["m_off"], co*4)])
            if "lut_off" in d:
                spans.append((d["lut_off"], 512))
        cursor = start
        for off, size in sorted(spans):
            assert off == cursor and size > 0, (cursor, off)
            cursor += size
        assert cursor == end
    w16_bytes = 0
    rows = []

    def array(values):
        return "{" + ", ".join(map(str, values)) + "}"

    for i, (name, d) in enumerate(items):
        if i in (0, SPLIT, len(first)):
            # Subtract CUT for S1 backend. Append S2 after the full backend,
            # retaining global SLA layer IDs but restarting tensor lifetimes.
            base = {0: 0, SPLIT: CUT, len(first): CUT-len(raw1)}[i]
            blob = raw2 if i == len(first) else raw1
            ids = {H3 if i == SPLIT else "focus": -1}
            if i == SPLIT:
                front_w16 = w16_bytes
                w16_bytes = 0
        ids[name] = i if i < SPLIT else i - SPLIT
        ci, h, w = d["in_shape"]
        co, oh, ow = d["shape"]
        k = d.get("kernel", 0)
        wo = w16 = bo = mo = lut = 0
        assert all(-1 <= ids[x] < ids[name] for x in d["inputs"])
        assert all(ids[x] >= 0 for x in d["inputs"][1:])
        if i < SPLIT:
            if k == 1:
                assert co%2 == 0 and (oh*ow)%2 == 0 and d["op"] != "head"
            elif k:
                assert k == 3 and d["dilation"] == 1
                assert (ci,h,w,d["stride"]) in ((12,48,72,2),(24,24,36,1),(24,24,36,2))
            elif d["op"] == "pool":
                assert (ci,h,w) == (24,24,36) and layers[d["inputs"][0]]["op"] == "add"
            elif d["op"] == "gate":
                assert ci == 24 and layers[d["inputs"][0]]["op"] == "add"
        if k:
            assert d["m_bytes"] == 4 and d["m_count"] == co
            assert 0 < ci <= (128 if base else 48) and d["hi"] == 127
            assert d["op"] in ("conv", "relu", "add", "height", "width", "head")
            if k == 1:
                assert d["groups"] == 1 and h*w == oh*ow
                padded = (ci + 3) & ~3
                assert padded in ((8, 12, 24, 32, 40, 48, 64) if base else (8, 12, 24))
                count = ci * co
                expanded = padded * co
            else:
                assert k in (3, 5) and ci == co == d["groups"] and ci % 4 == 0
                assert d["op"] in ("relu", "conv") and d["padding"] == k//2*d["dilation"]
                count = expanded = k*k*ci
            wo, bo, mo = (d[key] for key in ("w_off", "b_off", "m_off"))
            assert 0 <= wo <= len(blob)-count and min(bo, mo) >= 0 and bo % 4 == mo % 4 == 0
            w16 = w16_bytes
            w16_bytes += 2*expanded
            bias = struct.unpack_from(f"<{co}i", blob, d["b_off"])
            mult = struct.unpack_from(f"<{co}i", blob, d["m_off"])
            assert list(mult) == d["m_fix"] and min(mult) >= 0
            # Bound both the dot and its rounded Q31 result for signed 32-bit saturation.
            bound = max(map(abs, bias)) + 128*128*(ci if k == 1 else k*k)
            assert bound < 2**31 and bound*max(mult) + 128*d["skip_m_fix"] + 2**30 < 2**62
            if d["op"] in ("height", "width"):
                lut = d["lut_off"]
                assert lut >= 0 and lut % 2 == 0
                assert max(struct.unpack_from("<256H", blob, lut)) <= 32768
        else:
            assert d["op"] in ("pool", "gate", "up", "linvit", "global_pool", "head_bias_add", "add")
        if k:
            wo, bo, mo = wo-base, bo-base, mo-base
            if "lut_off" in d:
                lut -= base
        skip = d.get("skip_m_fix", 0)
        pool = d.get("pool_m", [0, 0])
        gate = d.get("gate_m", 0)
        if d["op"] == "linvit":
            assert (d["heads"], d["dim"], d["tokens"], ci, co) == (4, 16, 54, 192, 64)
            pool = [d["kv_m_fix"], d["out_m_fix"]]
        if d["op"] == "add" and not k:
            assert d["linear"] and d["shape"] == [64, 6, 9]
        if d["op"] == "global_pool":
            assert d["in_shape"] == [64, 3, 3] and d["shape"] == [64, 1, 1]
        if d.get("linear") or d["op"] == "global_pool":
            pool = [d["m_fix"], 0]
        if d["op"] == "head_bias_add":
            assert d["inputs"] == ["head_cls_tower_2", "global_head"]
            prior = [d["m_fix"], skip]
            assert all(len(a) == 5 and all(0 <= m < 2**31 for m in a) for a in prior)
            skip = 0
        assert 0 <= skip <= 2**31 and 0 <= gate < 2**32 and all(0 <= m < 2**31 for m in pool)
        ins = [ids[key] for key in d["inputs"]]
        rows.append("    " + array(["V35_" + d["op"].upper(), k, d.get("stride", 1),
                    d.get("padding", 0), d.get("dilation", 1), array(ins + [-2]*(3-len(ins))),
                    ci, h, w, co, oh, ow, wo, w16, bo, mo, lut, skip, array(pool), gate]) + ",")
    assert w16_bytes % 4 == 0
    types = """enum { V35_CONV, V35_RELU, V35_ADD, V35_HEIGHT, V35_WIDTH, V35_HEAD, V35_UP, V35_POOL, V35_GATE, V35_LINVIT, V35_GLOBAL_POOL, V35_HEAD_BIAS_ADD };
typedef struct {
    uint8_t op, kernel, stride, padding, dilation;
    int8_t inputs[3];
    uint16_t cin, in_h, in_w, cout, out_h, out_w;
    uint32_t w_off, w16_off, b_off, m_off, lut_off;
    int64_t skip_m_fix;
    int32_t pool_m[2];
    int64_t gate_m;
} v35_layer_t;
"""
    header = f"""#ifndef V35_SLA_MODEL_DATA_H
#define V35_SLA_MODEL_DATA_H
#include <stdint.h>
#define AF_V35_W_BYTES {len(raw)-CUT}u
#define AF_V35_W16_BYTES {w16_bytes}u
#define AF_IN_W 144u
#define AF_IN_H 96u
#define AF_FOCUS_W 72u
#define AF_FOCUS_H 48u
#define AF_V35_NLAYERS {len(bs)+len(rs)}u
#define V36_S2_START {len(bs)}u
#define AF_V35_ARENA_BYTES {max(ba, ra)}u
{types}static const uint32_t V35_SLOTS[AF_V35_NLAYERS] = {array(bs+rs)};
static const v35_layer_t V35_LAYERS[AF_V35_NLAYERS] = {{
"""
    header += "\n".join(rows[SPLIT:]) + "\n};\n"
    header += f"static const int32_t V36_PRIOR[2][5] = {{{array(prior[0])}, {array(prior[1])}}};\n"
    for head, model, group in (("p3", meta, 0), ("p4", meta, 1), ("roi", roi, 0)):
        scales = [s for key in model["outputs"][group] for s in model["layers"][key]["head_scale"]]
        assert len(scales) == 9
        q16 = [round(v * 65536) for v in scales]
        assert min(q16) > 0 and max(q16)*128*216 < 2**31
        header += f"static const int32_t V35_{head.upper()}_HEAD_Q16[9] = {array(q16)};\n"
    old = (HERE.parent / "plugin/af28_model_data.h").read_text(encoding="utf-8")
    for name, count in (("SIG_TAB", 257), ("EXP_TAB", 81)):
        table = re.search(rf"static const unsigned short {name}\[{count}\] = {{.*?}};", old, re.S)
        assert table
        header += table.group() + "\n"
    front = raw[:CUT]
    front_header = f"""#ifndef V35_MAS_FRONT_DATA_H
#define V35_MAS_FRONT_DATA_H
#include <stdint.h>
#define AF_V35_FRONT_NLAYERS {SPLIT}u
#define AF_V35_FRONT_W_BYTES {len(front)}u
#define AF_V35_FRONT_W16_BYTES {front_w16}u
#define AF_V35_FRONT_ARENA_BYTES {fa}u
#define AF_V35_H3_BYTES {prod(layers[H3]["shape"])}u
#define AF_V35_H3_SLOT {fs[-1]}u
#define AF_V35_WEIGHTS_CRC32 0x{zlib.crc32(front) & 0xffffffff:08X}u
{types.replace("v35_layer_t", "v35_front_layer_t")}static const uint32_t V35_FRONT_SLOTS[AF_V35_FRONT_NLAYERS] = {array(fs)};
static const v35_front_layer_t V35_FRONT_LAYERS[AF_V35_FRONT_NLAYERS] = {{
"""
    front_header += "\n".join(rows[:SPLIT]) + "\n};\n#endif\n"
    return raw, header + "#endif\n", front_header


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Asset validation requires Python assertions")
    weights, header, front_header = pack(DEPLOY)
    (HERE / "v35_sla_weights.bin").write_bytes(weights[CUT:])
    (HERE / "v35_sla_model_data.h").write_bytes(header.encode("ascii"))
    plugin = HERE.parent / "plugin"
    (plugin / "v35_mas_front_weights.bin").write_bytes(weights[:CUT])
    (plugin / "v35_mas_front_data.h").write_bytes(front_header.encode("ascii"))
