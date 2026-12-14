"""usmap 二进制序列化 —— 标准格式（CUE4Parse / UAssetAPI 兼容）

标准布局:
  u16 magic = 0x30C4
  u8  version = 0            # 0 = Initial，不读 versioning
  u32 nameCount
  repeat nameCount: u32 len + utf8      # 索引 0 = "None"
  u32 enumCount
  u32 structCount
  repeat: u32 nameIdx, u32 superIdx, u16 propCount, u16 serializablePropCount,
          repeat prop: u16 idx, u8 arrayDim, u32 nameIdx, u8 type, [extra]
"""
import json, struct

structs = json.load(open(r"D:\ue_work\usmap_structs.json"))
print(f"structs {len(structs)}")

# ---- 名字表：索引 0 固定 None ----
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

for s in structs:
    ni(s["name"])
    if s["super"]:
        ni(s["super"])
    for p in s["props"]:
        pn, ut, sname, inner, dim = p
        ni(pn)
        if ut in (9, 24) and sname:
            ni(sname)
        if ut == 8 and inner and inner[0] == "struct" and inner[1]:
            ni(inner[1])
        if ut == 22 and inner:
            for tag, tt, tn in inner:
                if tn and tt in (9, 24):
                    ni(tn)

print(f"names {len(names)}")

def wstr(buf, s):
    b = s.encode("utf-8")
    if len(b) > 255:
        b = b[:255]
    buf += struct.pack("<B", len(b))
    buf += b

body = bytearray()
body += struct.pack("<I", len(names))
for s in names:
    wstr(body, s)

body += struct.pack("<I", 0)              # enumCount
body += struct.pack("<I", len(structs))

for s in structs:
    props = s["props"]
    body += struct.pack("<I", ni(s["name"]))
    body += struct.pack("<I", ni(s["super"]) if s["super"] else 0)
    body += struct.pack("<H", len(props))
    body += struct.pack("<H", len(props))   # serializablePropCount
    for i, (pn, ut, sname, inner, dim) in enumerate(props):
        body += struct.pack("<H", i)
        body += struct.pack("<B", dim)
        body += struct.pack("<I", ni(pn))
        body += struct.pack("<B", ut)
        if ut == 24:                        # EnumProperty
            body += struct.pack("<B", 0)    # innerType = ByteProperty
            body += struct.pack("<I", ni(sname) if sname else 0)
        elif ut == 9:                       # StructProperty
            body += struct.pack("<I", ni(sname))
        elif ut == 8:                       # ArrayProperty
            it, inn = inner if inner else ("byte", None)
            if it == "struct":
                body += struct.pack("<B", 9)
                body += struct.pack("<I", ni(inn))
            elif it == "object":
                body += struct.pack("<B", 4)
            else:
                body += struct.pack("<B", 0)
        elif ut == 22:                      # MapProperty
            for tag, tt, tn in (inner if inner else (("mapkey", 0, None), ("mapval", 0, None))):
                body += struct.pack("<B", tt)
                if tt == 9:
                    body += struct.pack("<I", ni(tn) if tn else 0)
                elif tt == 24:
                    body += struct.pack("<B", 0)
                    body += struct.pack("<I", ni(tn) if tn else 0)
        elif ut == 23:                      # SetProperty
            body += struct.pack("<B", 0)

out = bytearray()
out += struct.pack("<H", 0x30C4)            # magic
out += struct.pack("<B", 0)                 # version 0 (Initial)
out += struct.pack("<B", 0)                 # compressionMethod = None
out += struct.pack("<I", len(body))         # compressedSize
out += struct.pack("<I", len(body))         # decompressedSize
out += body

open(r"D:\ue_work\nte.usmap", "wb").write(out)
print(f"写出 D:\\ue_work\\nte.usmap  {len(out):,} 字节")

# ---- 自检：按标准格式读回 ----
d = bytes(out)
p = 0
assert struct.unpack_from("<H", d, p)[0] == 0x30C4; p += 2
ver = d[p]; p += 1
comp = d[p]; p += 1
cs, ds = struct.unpack_from("<II", d, p); p += 8
assert cs == ds, (cs, ds)
nc = struct.unpack_from("<I", d, p)[0]; p += 4
rt = []
for _ in range(nc):
    l = d[p]; p += 1
    rt.append(d[p:p+l].decode()); p += l
ec = struct.unpack_from("<I", d, p)[0]; p += 4
sc = struct.unpack_from("<I", d, p)[0]; p += 4
print(f"读回: ver={ver} comp={comp} names={len(rt)} enums={ec} structs={sc}")
ok = 0
for _ in range(sc):
    a, b = struct.unpack_from("<II", d, p); p += 8
    n, sn = struct.unpack_from("<HH", d, p); p += 4
    assert a < len(rt) and b < len(rt), (a, b, len(rt))
    for _ in range(n):
        idx, dim, nm = struct.unpack_from("<HBI", d, p); p += 7
        t = d[p]; p += 1
        assert nm < len(rt)
        if t == 24:
            p += 5
        elif t == 9:
            p += 4
        elif t == 8:
            it = d[p]; p += 1
            if it == 9: p += 4
        elif t == 22:
            for _k in range(2):
                kt = d[p]; p += 1
                if kt == 9: p += 4
                elif kt == 24: p += 5
        elif t == 23:
            p += 1
    ok += 1
print(f"解析通过 {ok} 个 struct, 消耗 {p}/{len(d)} 字节, 剩余 {len(d)-p}")
