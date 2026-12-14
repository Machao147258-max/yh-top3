# -*- coding: utf-8 -*-
"""StaticParameterSetRuntimeData / StaticSwitchParameter 布局现场解码
验证假设: StaticSwitchParameter 元素 = [bool][ParameterInfo][bool][FGuid] 35B/元素
"""
import struct
import usmaplib

PKG = r"C:\Users\20751\Desktop\绝区0\异环UE5\work\mi.bin"
USMAP = r"C:\Users\20751\Desktop\绝区0\异环UE5\work\v13.usmap"

d = open(PKG, "rb").read()
m = usmaplib.load(USMAP)
idx = {s[0]: s for s in m["structs"]}


def show_struct(name):
    s = idx.get(name)
    if not s:
        print(f"{name}: <missing in usmap>")
        return
    print(f"--- {name} super={s[1]} propcount={s[2]} serialized={s[3]}")
    for p in s[4]:
        print(f"    [{p[0]}] {p[2]:36s} {p[3]}")


for n in ("StaticParameterSetRuntimeData", "StaticSwitchParameter",
          "MaterialParameterInfo", "MaterialInstanceConstant"):
    show_struct(n)


# ---- 名称表: 从文件头部扫描连续合法 FString 序列 ----
def find_names():
    for start in range(0, 8192):
        off = start
        names = []
        for i in range(512):
            if off + 4 > len(d):
                break
            ln = struct.unpack_from("<i", d, off)[0]
            if ln <= 0 or ln > 512:
                break
            s = d[off + 4:off + 4 + ln - 1]
            if ln - 1 > 0 and not all(32 <= c < 127 for c in s):
                break
            names.append(s.decode())
            off += 4 + ln
        if len(names) >= 32:
            return start, names
    return None, None


nstart, names = find_names()
if names:
    print(f"\n=== name table @ {nstart}, {len(names)} entries ===")
    for i, n in enumerate(names):
        mark = " <=="
        print(f"  [{i:3d}] {n}{mark if i in (4, 12) else ''}")


def frag(u):
    return dict(skip=u & 0x7F, z=(u >> 7) & 1, val=(u >> 8) & 0x7F, last=(u >> 15) & 1)


# ---- StaticParameterSetRuntimeData @3450 ----
p = 3450
h, = struct.unpack_from("<H", d, p)
print(f"\n=== SPSRD header @ {p}: {frag(h)}")
p += 2
cnt, = struct.unpack_from("<i", d, p)
p += 4
print(f"=== StaticSwitchParameters count={cnt}, elements @ {p}")
for e in range(cnt):
    h, = struct.unpack_from("<H", d, p)
    p += 2
    bA = d[p]; p += 1
    mh, = struct.unpack_from("<H", d, p); p += 2
    nameidx, namenum = struct.unpack_from("<ii", d, p); p += 8
    assoc = d[p]; p += 1
    index, = struct.unpack_from("<i", d, p); p += 4
    bB = d[p]; p += 1
    guid = d[p:p + 16]; p += 16
    nm = names[nameidx] if names and 0 <= nameidx < len(names) else "?"
    gh = frag(mh)
    print(f"  elem[{e}] @elemhdr={p-37:5d} bA={bA} name[{nameidx}]='{nm}'"
          f" num={namenum} assoc={assoc} idx={index} bB={bB}"
          f" guid={guid.hex().upper()}  (MPI frag={gh})")
print(f"=== array end @ {p}")

# ---- 尾部: MI 槽 40 / 43 + hasGuid ----
print(f"\n=== tail hex @ {p}: {d[p:p+48].hex()}")
# MaterialInstanceConstant 剩余非零槽: 40, 43; 依据 usmap 类型手工消耗
s = idx["MaterialInstanceConstant"]
own = {pr[0]: (pr[2], pr[3]) for pr in s[4]}
for slot in (40, 43):
    if slot not in own:
        print(f"  slot {slot}: <no mapping>")
        continue
    nm, tree = own[slot]
    print(f"  slot[{slot}] {nm} {tree} @ {p} raw={d[p:p+16].hex()}")
    # 简单尺寸推断
    def sz(t, dep=0):
        if t[0] == "s":
            return {0: 1, 1: 1, 2: 4, 3: 4, 4: 4, 5: 8, 6: 4, 7: 8, 10: 4, 11: 4,
                    12: 4, 13: 4, 14: 4, 15: 4, 16: 4, 17: 8, 18: 8, 19: 4,
                    20: 2, 21: 8, 22: 1, 23: 1, 24: 4, 25: 4, 26: 4, 27: 4,
                    28: 4, 29: 4, 30: 4, 31: 4, 32: 4, 33: 4}.get(t[1], 4)
        if t[0] == "struct":
            st = idx.get(t[1])
            if not st:
                return None
            tot = 0
            for pr in st[4]:
                z = sz(pr[3], dep + 1)
                if z is None:
                    return None
                tot += z
            return tot
        if t[0] == "enum":
            return sz(t[1], dep + 1)
        return None
    z = sz(tree)
    if z is not None:
        p += z
        print(f"    -> consumed {z}, next @ {p}")
tail, = struct.unpack_from("<i", d, p)
print(f"=== hasGuid candidate @ {p} = {tail}  (合法值 0/1)")
