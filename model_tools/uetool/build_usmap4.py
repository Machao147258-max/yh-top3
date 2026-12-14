# -*- coding: utf-8 -*-
"""usmap 构建器 v4 —— 严格按 UE FProperty 链语义重建

核心规则（本次已用真实资产 header 验证）:
  1) 容器(Array/Set/Map)的 Inner 属性在 FClassParams.PropertyArray 里占一个条目，
     但在 UStruct 的属性链里 **不占序列化槽位**，必须从输出中剔除，元素类型取自 Inner。
     - 判定: 紧随其后、同名、且 t 属于 {22 Array, 23 Map, 24 Set} 的那一条
     - Map 的 Inner 是 name_Key / name_Value 两条
     - Enum 的 Inner 是 UnderlyingType（t=0）紧邻其后的 t=30
  2) 输出索引从 0 连续编号（与真实 header 的 schema 索引空间一致）
  3) 类型映射 EPropertyGenFlags -> usmap EPropertyType

用法: py build_usmap4.py <out.usmap> [mask_hex]
"""
import json
import sys
import capstone
from elfbase import Elf
import usmaplib

e = Elf()
D = e.data
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = False

OUT = sys.argv[1] if len(sys.argv) > 1 else r"D:\ue_work\v7.usmap"
MASK = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0

BL_CLASS = 0x29B09FC
BL_STRUCT = 0x29B07A8

# EPropertyGenFlags -> usmap EPropertyType
TYPEMAP = {
    0: 0,    # Byte
    1: 0,    # Byte (enum underlying)
    2: 23,   # Int8
    3: 2,    # Int
    4: 21,   # Int64
    5: 20,   # UInt16
    6: 19,   # UInt32
    7: 18,   # UInt64
    8: 2,    # UnsizedInt
    9: 19,   # UnsizedUInt
    10: 3,   # Float
    11: 7,   # Double
    12: 1,   # Bool
    13: 17,  # SoftObject
    14: 14,  # WeakObject
    15: 15,  # LazyObject
    16: 4,   # Object
    17: 31,  # Class
    18: 4,   # Object
    19: 12,  # Interface
    20: 5,   # Name
    21: 10,  # Str
    22: 8,   # Array
    23: 24,  # Map
    24: 25,  # Set
    25: 9,   # Struct
    26: 6,   # Delegate
    27: 32,  # MulticastInlineDelegate
    28: 13,  # MulticastDelegate
    29: 11,  # Text
    30: 26,  # Enum
}

T_ARRAY, T_MAP, T_SET, T_STRUCT, T_ENUM = 22, 23, 24, 25, 30


def dec_adrp(w, pc):
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm >= (1 << 20):
        imm -= (1 << 21)
    return (pc & ~0xFFF) + (imm << 12)


def _u16(va, n=96):
    o = e.va2off(va)
    if o is None:
        return None
    raw = D[o:o + n * 2]
    out = []
    for i in range(0, len(raw) - 1, 2):
        c = raw[i] | (raw[i + 1] << 8)
        if c == 0:
            break
        if c < 0x20 or c > 0x7E:
            return None
        out.append(chr(c))
    return "".join(out) if len(out) >= 2 else None


_tc_cache = {}


def type_of(tc):
    """Z_Construct 地址 -> (kind, name)"""
    if not tc:
        return None, None
    if tc in _tc_cache:
        return _tc_cache[tc]
    o = e.va2off(tc)
    if o is None:
        _tc_cache[tc] = (None, None)
        return _tc_cache[tc]
    adrp, xr, blt = {}, {}, None
    for i in md.disasm(D[o:o + 70 * 4], tc):
        p = [x.strip() for x in i.op_str.split(",")] if i.op_str else []
        if i.mnemonic == "adrp" and len(p) == 2:
            adrp[p[0]] = dec_adrp(int.from_bytes(i.bytes, "little"), i.address)
        elif i.mnemonic == "add" and len(p) == 3 and p[1] in adrp and p[2].startswith("#"):
            xr[p[0]] = adrp[p[1]] + int(p[2][1:], 16)
        elif i.mnemonic == "bl":
            try:
                blt = int(i.op_str.lstrip("#"), 16)
            except Exception:
                blt = None
            break
    kind = name = None
    t = xr.get("x1")
    if blt == BL_CLASS:
        kind = "class"
        if t:
            name = _u16(t) or e.cstr(t, 80)
    elif blt == BL_STRUCT:
        kind = "struct"
        if t:
            nv = e.q(t + 0x18)
            name = e.cstr(nv, 120) if nv else None
    else:
        if t:
            nv = e.q(t + 0x18)
            s = e.cstr(nv, 120) if nv else None
            if s and s.replace("_", "").isalnum():
                kind, name = "struct", s
    _tc_cache[tc] = (kind, name)
    return _tc_cache[tc]


def read_props(pa, limit=800):
    out = []
    for i in range(limit):
        ptr = e.q(pa + i * 8)
        if not ptr:
            break
        np_ = e.q(ptr)
        nm = e.cstr(np_, 120) if np_ else None
        if not nm:
            break
        w18 = e.u32(ptr + 0x18) or 0
        # +0x30 的低字节是 ArrayDim（固定数组的元素个数），高位是类内字节偏移
        w30 = e.u32(ptr + 0x30) or 0
        dim = w30 & 0xFF
        out.append({"n": nm, "t": w18 & 0x3F, "tc": e.q(ptr + 0x38) or 0,
                    "fl": e.q(ptr + 0x10) or 0, "dim": dim if dim else 1})
    return out


def tree_of(t, tc):
    """单条属性描述 -> usmap type tree（仅用于非容器）"""
    ut = TYPEMAP.get(t, 0xFF)
    if ut == 0xFF:
        return None
    if ut == 9:                      # Struct
        _, nm = type_of(tc)
        return ("struct", nm) if nm else None
    if ut == 26:                     # Enum
        _, nm = type_of(tc)
        return ("enum", ("s", 0), nm or "None")
    return ("s", ut)


def build(props):
    """FClassParams 属性数组 -> [(name, tree)]，剔除 Inner，索引连续"""
    n = len(props)
    # 1) 标记 Inner 位置
    inner_of = {}          # 容器属性下标 -> Inner 条目
    kv = {}                # Map 属性名 -> (key条目, value条目)
    skip = set()
    for i, p in enumerate(props):
        nm = p["n"]
        if nm.endswith("_Key") or nm.endswith("_Value"):
            skip.add(i)
            continue
        if nm == "UnderlyingType" and i + 1 < n and props[i + 1]["t"] == T_ENUM:
            skip.add(i)
            continue
        if i + 1 < n and props[i + 1]["n"] == nm and props[i + 1]["t"] in (T_ARRAY, T_MAP, T_SET):
            inner_of[i + 1] = p
            skip.add(i)
    # Map 的 key/value
    for i, p in enumerate(props):
        if p["t"] != T_MAP:
            continue
        k = next((q for q in props if q["n"] == p["n"] + "_Key"), None)
        v = next((q for q in props if q["n"] == p["n"] + "_Value"), None)
        kv[p["n"]] = (k, v)

    out = []
    for i, p in enumerate(props):
        if i in skip:
            continue
        nm, t = p["n"], p["t"]
        dim = p.get("dim", 1) or 1
        if t in (T_ARRAY, T_SET):
            sh = inner_of.get(i)
            sub = tree_of(sh["t"], sh["tc"]) if sh else None
            if sub is None:
                sub = ("s", 0)
            ent = (nm, ("arr" if t == T_ARRAY else "set", sub))
        elif t == T_MAP:
            k, v = kv.get(nm, (None, None))
            kt = tree_of(k["t"], k["tc"]) if k else None
            vt = tree_of(v["t"], v["tc"]) if v else None
            ent = (nm, ("map", kt or ("s", 0), vt or ("s", 0)))
        else:
            tr = tree_of(t, p["tc"])
            if tr is None:
                continue
            ent = (nm, tr)
        # 固定数组（ArrayDim>1）在 schema 里占 dim 个连续槽位
        for _ in range(dim):
            out.append(ent)
    return out


# ---------------- 数据源 ----------------
allt = {x["name"]: x for x in json.load(open(r"D:\ue_work\all_types.json", encoding="utf-8"))}
reflect = json.load(open(r"D:\ue_work\reflect.json", encoding="utf-8"))
super_map = json.load(open(r"D:\ue_work\super_map.json", encoding="utf-8"))

types = {}
for nm, x in allt.items():
    types[nm] = {"kind": x["kind"], "super": x.get("super"), "props": x["props"]}

# reflect 里有 pa 的类：重读（带 flags，顺序可靠）
nfix = 0
for c in reflect:
    nm = c.get("cls")
    if not nm or not c.get("pa"):
        continue
    props = read_props(c["pa"])
    if not props:
        continue
    rec = types.setdefault(nm, {"kind": "class", "super": super_map.get(nm), "props": []})
    if len(props) >= len(rec["props"]):
        rec["props"] = props
        nfix += 1
    if not rec.get("super"):
        rec["super"] = super_map.get(nm)

for nm, t in types.items():
    if not t.get("super"):
        t["super"] = super_map.get(nm)

print(f"types={len(types)} reflect_fixed={nfix} mask={MASK:#x}")

# 计算"基类优先"的完整属性链：UE 的 unversioned schema 索引空间里，
# 基类属性排在前面，派生类属性从基类总数之后开始编号。
_flat_cache = {}


def flatten(nm, depth=0):
    if nm in _flat_cache:
        return _flat_cache[nm]
    t = types.get(nm)
    if t is None or depth > 24:
        return []
    _flat_cache[nm] = []          # 防环
    sup = t.get("super")
    base = flatten(sup, depth + 1) if sup and sup != nm else []
    out = base + build(t["props"])
    _flat_cache[nm] = out
    return out


m = usmaplib.load(r"D:\ue_work\nte3.orig.usmap")
m["structs"] = []
nprop = 0
for nm, t in types.items():
    ents = [[i, 1, pn, tr] for i, (pn, tr) in enumerate(flatten(nm))]
    nprop += len(ents)
    m["structs"].append([nm, None, len(ents), len(ents), ents])

n = usmaplib.save(m, OUT)
print(f"saved {OUT} {n:,} B  structs={len(m['structs'])} props={nprop:,}")

for k in ("SkeletalMesh", "MorphTarget", "SkinnedAsset", "Object"):
    s = next((x for x in m["structs"] if x[0] == k), None)
    if s:
        print(f"  {k:16s} super={str(s[1]):20s} n={len(s[4])}")
        if k == "SkeletalMesh":
            for p in s[4]:
                print(f"     {p[0]:2d} {p[2]:32s} {p[3]}")
