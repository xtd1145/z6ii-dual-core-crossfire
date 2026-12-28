"""V36 test vectors using the exporter integer Runner directly."""
import hashlib
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT/"tmp/oot_20261210"))
from export_v36_q31 import Runner, v

DEPLOY = ROOT / "runs/v36_abc_ll/deploy_q31"
BOOT = bytes((i * 37 + 13) & 255 for i in range(5184))


def runner(stage):
    meta = json.loads((DEPLOY / f"s{stage}_model_meta.json").read_text())
    return Runner(meta, (DEPLOY / f"s{stage}_weights.bin").read_bytes())


def unfocus(data, h, w):
    return np.frombuffer(data, "i1").reshape(1,h, w,2,2,-1).transpose(
        0,1,3,2,4,5).reshape(1,2*h,2*w,-1)


def cases():
    with np.load(ROOT / "tmp/oot_20261210/bench_v1_imgs.npz") as data:
        imgs = data["imgs"]
    assert imgs.dtype == np.uint8 and imgs.shape[1:] == (96, 144, 3)
    for idx, mode, ev in ((49, 1, 0), (23, 2, 0), (278, 3, 0), (278, 3, -2.5)):
        img = np.rint(imgs[idx] * 2.0**ev)
        q = np.rint(img * (127 / 127.5) - 127).astype(np.int8)
        yield idx, mode, ev, q.reshape(48, 2, 72, 2, 3).transpose(0, 2, 1, 3, 4).tobytes()


def _live_image(name):
    def plane(ch):
        return np.fromfile(ROOT / "tmp" / f"{name}_{ch}.bin", np.uint8).reshape(118, 176).astype(np.int32)
    y, cb, cr = plane("y"), plane("cb") - 128, plane("cr") - 128
    bgr = np.stack((y + ((454 * cb + 128) >> 8), y - ((88 * cb + 183 * cr + 128) >> 8),
                    y + ((359 * cr + 128) >> 8)), -1).clip(0, 255).astype(np.uint8)
    return bgr[np.ix_(np.arange(96) * 118 // 96, np.arange(144) * 176 // 144)]


def roi_cases():
    image = v.live_image("live_bird2") if v is not None else _live_image("live_bird2")
    live = np.rint(image * (127/127.5) - 127).astype("i1")
    bench = unfocus(list(cases())[2][-1],48,72)[0]
    for label, frame, box in (("live_bird2", live, (88,13,98,20)),
                              ("bench278", bench, (73,26,83,34)),
                              ("edge", bench, (0,0,32,29)),
                              ("flat", np.zeros_like(bench), (42,25,59,42)),
                              ("vehicle", unfocus(list(cases())[1][-1],48,72)[0], (71,40,81,52))):
        x,y,r,b = box
        side = min(96,max(48,round(max(r-x,b-y)*2.2)))
        left = min(144-side,max(0,round((x+r-side)/2)))
        top = min(96-side,max(0,round((y+b-side)/2)))
        j = ((np.arange(48)+.5)*side/48).astype(int)
        yield label,frame.reshape(48,2,72,2,3).transpose(0,2,1,3,4).tobytes(),box,frame[np.ix_(top+j,left+j)].tobytes()


# Regression coordinates in the protocol's integer space, after clipping.
BOXES = [(93,50,119,69), (41,38,128,69), (54,44,96,57), (73,26,83,34),
         (77,26,87,34), (16,12,30,24), (19,20,29,28), (1,20,16,31), (19,20,29,28), None]


def reference(frame=None):
    roi = frame is not None and len(frame)==6912
    model = runner(2 if roi else 1)
    meta = model.meta
    if frame is None:
        # Reuse Runner's Focus packing to seed the backend with arbitrary h2.
        layers = dict(list(meta["layers"].items())[10:])
        assert next(iter(layers.values()))["inputs"] == ["s3_0"]
        next(iter(layers.values()))["inputs"] = ["focus"]
        meta["layers"] = layers
        image = unfocus(BOOT,12,18)
    elif roi:
        image = np.frombuffer(frame,"i1").reshape(1,48,48,3)
    else:
        image = unfocus(frame,48,72)
        meta["outputs"].append(["s3_0"])
    outputs = model.run(image,verify=True)
    payload = frame if roi else BOOT if frame is None else outputs.pop()[0].tobytes()
    heads, gates = [], []
    for group, (reg, cls) in zip(meta["outputs"], outputs):
        heads.append(np.concatenate((reg,cls),axis=-1).transpose(0,3,1,2).tobytes())
        scale = round(meta["layers"][group[1]]["head_scale"][4]*65536)
        gates.append(int(cls[...,4].sum()*scale/cls[...,4].size))
    return payload,b"".join(heads),max(gates)


def check_bytes(actual, expected):
    diff = np.frombuffer(actual, "i1").astype(int) - np.frombuffer(expected, "i1")
    assert np.abs(diff).max() == 0, (np.abs(diff).max(), np.argmax(np.abs(diff)))


if __name__ == "__main__":
    for label, frame in [("boot", None)] + [(f"{i}/{ev}", f) for i, _, ev, f in cases()] + [(n,c) for n,_,_,c in roi_cases()]:
        h3, heads, gate = reference(frame)
        print(label, gate, hashlib.sha256(h3).hexdigest(), hashlib.sha256(heads).hexdigest())
