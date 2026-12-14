# -*- coding: utf-8 -*-
"""材质属性块布局求解器

给定 header 的非零索引与原始字节，尝试不同的 (基类槽位数, PhysicalMaterialMap 维度)
组合，按 usmap 类型模拟字节消耗，用属性块之后的 hasGuid(int32 0/1) 作为校验。
"""
import struct
import sys
import json
import usmaplib

PKG = r"D:\ue_work\mi.bin"
USMAP = r"D:\ue_work\v9.usmap"
BASE = 1992          # 导出起点
PROPS = 2008         # 属性块起点
NONZERO = [10, 13, 18, 19, 24, 25, 27, 33, 34, 40, 43]
SLOTS = 44

d = open(PKG, "rb").read()
m = usmaplib.load(USMAP)
idx = {s[0]: s for s in m["structs"]}

MI = [p[2] for p in idx["MaterialInterface"][4]]
MII = [(p[2], p[3]) for p in idx["MaterialInstance"][4]]
# MaterialInstance 在扁平化后含基类，取其后 34 条（本类自己的）
own = MII[len(MI):]


def size_of(tree, depth=0):
    if depth > 6:
        return 4
    k = tree[0]
    if k == "s":
        return {0: 1, 1: 1, 2: 4, 3: 4, 4: 4, 5: 8, 6: 4, 7: 8, 10: 4, 11: 4,
                12: 4, 13: 4, 14: 4, 15: 4, 16: 4, 17: 8, 18: 8, 19: 4,
                20: 2, 21: 8, 22: 1, 23: 1, 24: 4, 25: 4, 26: 4, 27: 4,
                28: 4, 29: 4, 30: 4, 31: 4, 32: 4, 33: 4}.get(tree[1], 4)
    if k == "struct":
        s = idx.get(tree[1])
        if not s:
            return None
        t = 0
        for p in s[4]:
            z = size_of(p[3], depth + 1)
            if z is None:
                return None
            t += z
        return t
    if k == "enum":
        return size_of(tree[1], depth + 1)
    return None


def dump(start, n):
    return " ".join(f"{b:02x}" for b in d[start:start + n])


def run(base_n, pmap_dim, verbose=True):
    seq = MI[:base_n]
    # 组装本类属性序列，PhysicalMaterialMap 展开 pmap_dim 次
    for name, tree in own:
        if name == "PhysicalMaterialMap":
            seq.extend([(name, tree)] * pmap_dim)
        else:
            seq.append((name, tree))
    p = PROPS
    log = []
    for i in NONZERO:
        if i >= len(seq):
            log.append(f"  [{i}] <越界>")
            break
        name, tree = seq[i]
        sz = size_of(tree)
        if sz is None:
            log.append(f"  [{i}] {name} {tree} <未知尺寸>")
            break
        raw = d[p:p + sz]
        val = None
        if sz in (1, 2, 4, 8):
            val = int.from_bytes(raw, "little", signed=True)
        log.append(f"  [{i:2d}] {name:24s} {str(tree):46s} sz={sz:3d} @{p} raw={raw.hex()[:24]} val={val}")
        p += sz
    guid = struct.unpack_from("<i", d, p)[0] if p + 4 <= len(d) else None
    if verbose:
        print(f"--- base={base_n} pmapDim={pmap_dim}  end={p}  hasGuid={guid}  slots={len(seq)}")
        for l in log:
            print(l)
        print(f"  next bytes: {dump(p, 24)}")
    return p, guid, len(seq)


for b in (0, 1, 8, 9, 10):
    for pd in (1, 8):
        run(b, pd)
        print()
