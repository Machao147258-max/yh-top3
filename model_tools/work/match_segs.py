# -*- coding: utf-8 -*-
"""把扫描出的属性数组段归属到类：
- 从 ctor 反汇编取 sizeof（mov w4, #imm）
- 段的属性 offset（w30>>8）必须单调递增且全部 < sizeof
- 段尾属性必须贴近 sizeof（剩余 < sizeof*0.2 或 < 96B）
输出 seg_class.json: {cls: pa}
"""
import json
import pickle
import capstone
import numpy as np
from elfbase import Elf

e = Elf()
D = e.data
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = False

segs = pickle.load(open(r"D:\ue_work\proparrays.pkl", "rb"))
cu = json.load(open(r"D:\ue_work\cu_classes.json", encoding="utf-8"))
reflect = json.load(open(r"D:\ue_work\reflect.json", encoding="utf-8"))
known = {c["cls"]: c["pa"] for c in reflect if c.get("pa")}
print(f"segs={len(segs)} classes={len(cu)} known_pa={len(known)}")


def seg_info(pa, names):
    """返回 (offs, types, dims) —— offs 用 (offset, is_bitfield) """
    out = []
    for i, nm in enumerate(names):
        ptr = e.q(pa + i * 8)
        if not ptr:
            break
        w18 = e.u32(ptr + 0x18) or 0
        w30 = e.u32(ptr + 0x30) or 0
        flags = e.q(ptr + 0x10) or 0
        t = w18 & 0x3F
        bit = t == 12 or (flags & 0x40000000002000) == 0x40000000002000
        out.append((w30 >> 8, t, w30 & 0xFF, bit))
    return out


def sizeof_of(ctor):
    o = e.va2off(ctor)
    if o is None:
        return None
    n = 0
    for i in md.disasm(D[o:o + 60 * 4], ctor):
        if i.mnemonic in ("mov", "movz", "orr"):
            p = [x.strip() for x in i.op_str.split(",")]
            if len(p) == 2 and p[0] == "w4" and p[1].startswith("#"):
                try:
                    return int(p[1][1:], 0)
                except Exception:
                    pass
            if len(p) == 4 and p[0] == "w4" and "lsl" in p[3]:
                try:
                    return int(p[1][1:], 0) << int(p[3].split("#")[1])
                except Exception:
                    pass
        n += 1
        if n > 58:
            break
    return None


classes = []
for c in cu:
    sz = sizeof_of(c["ctor"])
    if sz:
        classes.append((c["cls"], c["ctor"], sz))
print(f"有 sizeof 的类 {len(classes)}")
print("样例:", classes[:5])

# 预处理段
sinfo = []
for base, L, names in segs:
    inf = seg_info(base, names)
    if len(inf) < 2:
        continue
    offs = [x[0] for x in inf if not x[3]]
    if not offs:
        continue
    mono = all(offs[i] <= offs[i + 1] for i in range(len(offs) - 1))
    sinfo.append({"pa": base, "L": L, "names": names, "inf": inf,
                  "offs": offs, "mono": mono,
                  "max_off": max(offs), "min_off": min(offs)})
print(f"可用段 {len(sinfo)}  单调 {sum(1 for s in sinfo if s['mono'])}")

# 用已知 pa 反查它们的 sizeof，验证约束
bypa = {s["pa"]: s for s in sinfo}
cls_sz = {}
for nm, ctor, sz in classes:
    cls_sz.setdefault(nm, sz)
ok = bad = 0
for nm, pa in list(known.items()):
    s, sz = bypa.get(pa), cls_sz.get(nm)
    if not s or not sz:
        continue
    if s["max_off"] < sz and s["mono"]:
        ok += 1
    else:
        bad += 1
        if bad <= 6:
            print(f"  不符 {nm} pa={pa:#x} sizeof={sz} max_off={s['max_off']} mono={s['mono']} n={s['L']}")
print(f"已知 pa 通过 sizeof 约束 {ok} / 不符 {bad}")

# 对缺失类做匹配
missing = [nm for nm, _, _ in classes if nm not in known]
print(f"缺失 pa 的类 {len(missing)}")

matched = {}
for nm in missing:
    sz = cls_sz[nm]
    cands = []
    for s in sinfo:
        if not s["mono"]:
            continue
        if s["max_off"] >= sz:
            continue
        # 段尾贴近类尾
        if sz - s["max_off"] > 96:
            continue
        cands.append(s)
    if len(cands) == 1:
        matched[nm] = (cands[0]["pa"], cands[0]["L"], cands[0]["names"][:4])
print(f"唯一匹配 {len(matched)}")
for nm in ("Texture2D", "Texture", "StreamableRenderAsset", "Object",
           "MaterialInstanceConstant", "SkeletalMeshComponent", "StaticMeshComponent"):
    print(f"  {nm:26s} -> {matched.get(nm)}")

json.dump({k: v[0] for k, v in matched.items()},
          open(r"D:\ue_work\seg_class.json", "w", encoding="utf-8"), ensure_ascii=False)
print("written seg_class.json")
