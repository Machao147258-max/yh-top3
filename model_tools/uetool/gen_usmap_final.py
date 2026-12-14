# -*- coding: utf-8 -*-
"""
按 CUE4Parse 源码（UsmapParser.cs / UsmapProperties.cs / EPropertyType.cs）逐行规则
生成标准 usmap。

布局（version=0, Initial）:
  u16 magic 0x30C4
  u8  version
  u8  compressionMethod
  u32 compressedSize
  u32 decompressedSize
  ---- body ----
  u32 nameCount; 每个: u8 len + utf8
  u32 enumCount; 每个: u32 name + u8 count + count*(u32 name)
  u32 structCount; 每个:
      u32 name | u32 super
      u16 propertyCount | u16 serializablePropertyCount
      每个属性: u16 index | u8 arrayDim | u32 name | u8 type | extra

extra 规则（UsmapProperties.ParsePropertyType）:
  Enum(26)    : innerType(递归) + u32 enumName
  Struct(9)   : u32 structName
  Set(25)/Array(8)/Optional(28) : innerType(递归)
  Map(24)     : innerType(递归) + valueType(递归)
"""
import json
import struct
import sys

SRC = r"D:\ue_work\usmap_structs.json"
OUT = sys.argv[1] if len(sys.argv) > 1 else r"D:\ue_work\nte2.usmap"

# 源类型码 -> usmap EPropertyType
TMAP = {
    0: 0,    # Byte
    1: 1,    # Bool
    2: 2,    # Int
    3: 3,    # Float
    4: 4,    # Object
    5: 5,    # Name
    6: 6,    # Delegate
    7: 7,    # Double
    8: 8,    # Array
    9: 9,    # Struct
    10: 10,  # Str
    11: 11,  # Text
    12: 12,  # Interface
    13: 13,  # MulticastDelegate
    14: 14,  # WeakObject
    15: 33,  # SoftClass
    16: 18,  # UInt64
    17: 19,  # UInt32
    18: 20,  # UInt16
    19: 21,  # Int64
    20: 23,  # Int8
    21: 22,  # Int16
    22: 24,  # Map
    23: 25,  # Set
    24: 26,  # Enum
    29: 31,  # Class
    30: 32,  # MulticastInlineDelegate
}

structs = json.load(open(SRC, encoding="utf-8"))
SUPER = json.load(open(r"D://ue_work//super_map.json", encoding="utf-8"))
n_super = 0
for s0 in structs:
    p0 = SUPER.get(s0["name"])
    if p0:
        s0["super"] = p0
        n_super += 1
print(f"输入 struct: {len(structs)}  填充 super: {n_super}")

names = ["None"]
nidx = {"None": 0}


def ni(s):
    if not s:
        return 0
    if s in nidx:
        return nidx[s]
    nidx[s] = len(names)
    names.append(s)
    return nidx[s]


def usmap_type(src_type, sn, inner):
    """把源属性转成 usmap 类型码"""
    return TMAP.get(src_type, 0xFF)


# ---------- 先遍历一遍收集名字 ----------
def collect_prop(p):
    name, st, sn, inner, dim = p
    ni(name)
    ut = TMAP.get(st, 0xFF)
    if ut == 26:            # Enum
        ni(sn)
    elif ut == 9:           # Struct
        ni(sn)
    elif ut == 24:          # Map
        if inner and len(inner) == 2:
            for k in inner:
                collect_inner(k)
        else:
            collect_inner(inner)
    elif ut in (8, 25, 28):  # Array / Set / Optional
        collect_inner(inner)


def collect_inner(inn):
    """inn 可能是 ['byte', None] 或 (name, type, sub)"""
    if inn is None:
        return
    if isinstance(inn, (list, tuple)) and len(inn) >= 2 and isinstance(inn[1], int):
        t = inn[1]
        sub = inn[2] if len(inn) > 2 else None
        ut = TMAP.get(t, 0xFF)
        if ut in (9, 26):
            ni(sub)
        elif ut == 24:
            pass
        elif ut in (8, 25, 28):
            pass
    elif isinstance(inn, str):
        ni(inn)


for s in structs:
    ni(s["name"])
    ni(s["super"])
    for p in s["props"]:
        collect_prop(p)

print(f"名字表: {len(names)}")


# ---------- 写属性 ----------
def w_type(buf, src_type, sn, inner):
    ut = TMAP.get(src_type, 0xFF)
    buf += struct.pack("<B", ut)
    if ut == 26:                     # Enum
        # innerType 递归：TEnumAsByte 的底层是 Byte
        buf += struct.pack("<B", 0)  # inner = ByteProperty
        buf += struct.pack("<I", ni(sn))
    elif ut == 9:                    # Struct
        buf += struct.pack("<I", ni(sn))
    elif ut == 24:                   # Map
        if inner and len(inner) == 2:
            k, v = inner[0], inner[1]
            buf = w_inner(buf, k)
            buf = w_inner(buf, v)
        else:
            buf = w_inner(buf, inner)
    elif ut in (8, 25, 28):          # Array / Set / Optional
        buf = w_inner(buf, inner)
    return buf


def w_inner(buf, inn):
    """写一个递归的 inner 类型"""
    if inn is None:
        buf += struct.pack("<B", 0)  # ByteProperty 兜底
        return buf
    if isinstance(inn, (list, tuple)):
        # ['byte', None] 形式：元素是 (类型名, 子名)
        t = inn[1] if len(inn) > 1 else 0
        sub = inn[2] if len(inn) > 2 else None
        if isinstance(t, str):
            # 名字形式，按 byte 处理
            buf += struct.pack("<B", 0)
            return buf
        ut = TMAP.get(t, 0xFF)
        buf += struct.pack("<B", ut)
        if ut == 9:
            buf += struct.pack("<I", ni(sub if isinstance(sub, str) else None))
        elif ut == 26:
            buf += struct.pack("<B", 0)
            buf += struct.pack("<I", ni(sub if isinstance(sub, str) else None))
        elif ut == 24:
            buf += struct.pack("<B", 0)
            buf += struct.pack("<B", 0)
        elif ut in (8, 25, 28):
            buf += struct.pack("<B", 0)
        return buf
    buf += struct.pack("<B", 0)
    return buf


body = bytearray()

# 名字表
body += struct.pack("<I", len(names))
for s in names:
    e = s.encode("utf-8")
    body += struct.pack("<B", len(e))
    body += e

# enum 表：源数据没有单独 enum 定义
body += struct.pack("<I", 0)

# struct 表
body += struct.pack("<I", len(structs))
for s in structs:
    body += struct.pack("<I", ni(s["name"]))
    body += struct.pack("<I", ni(s["super"]) if s["super"] else 0)
    props = s["props"]
    body += struct.pack("<H", len(props))
    body += struct.pack("<H", len(props))
    for i, p in enumerate(props):
        name, st, sn, inner, dim = p
        body += struct.pack("<H", i)
        body += struct.pack("<B", dim if isinstance(dim, int) and 0 < dim < 256 else 1)
        body += struct.pack("<I", ni(name))
        body = w_type(body, st, sn, inner)

hdr = struct.pack("<H", 0x30C4) + struct.pack("<B", 0) + struct.pack("<B", 0)
hdr += struct.pack("<I", len(body)) + struct.pack("<I", len(body))

open(OUT, "wb").write(hdr + bytes(body))
print(f"写出 {OUT}  {len(hdr)+len(body):,} 字节  (body {len(body):,})")

# ---- 自检：按 CUE4Parse 规则读回 ----
d = bytes(hdr + bytes(body))
p = 0
assert struct.unpack_from("<H", d, p)[0] == 0x30C4
p += 2
ver = d[p]; p += 1
cm = d[p]; p += 1
cs, ds = struct.unpack_from("<II", d, p); p += 8
assert cs == ds == len(body), (cs, ds, len(body))
nc = struct.unpack_from("<I", d, p)[0]; p += 4
lut = []
for _ in range(nc):
    l = d[p]; p += 1
    lut.append(d[p:p + l].decode()); p += l
ec = struct.unpack_from("<I", d, p)[0]; p += 4
sc = struct.unpack_from("<I", d, p)[0]; p += 4
print(f"读回: ver={ver} names={len(lut)} enums={ec} structs={sc}")


def r_type(p):
    ut = d[p]; p += 1
    if ut == 26:
        p = r_type(p)
        p += 4
    elif ut == 9:
        p += 4
    elif ut == 24:
        p = r_type(p)
        p = r_type(p)
    elif ut in (8, 25, 28):
        p = r_type(p)
    return p


total_props = 0
for i in range(sc):
    a, b = struct.unpack_from("<II", d, p); p += 8
    pc, spc = struct.unpack_from("<HH", d, p); p += 4
    for _ in range(spc):
        p += 3
        p += 4
        p = r_type(p)
        total_props += 1
print(f"读完: pos={p} / {len(d)}  属性总数={total_props}  剩余={len(d)-p}")
assert p == len(d), "字节未精确消耗完"
print("自检通过：字节精确消耗")
