"""usmap 序列化 —— 参数化宽度，用于探测 CUE4Parse 实际布局"""
import json, struct, sys

NAME_LEN = sys.argv[1] if len(sys.argv) > 1 else "u8"    # u8|u32
PROP_W = sys.argv[2] if len(sys.argv) > 2 else "u16"     # u16|u32
IDX_W = sys.argv[3] if len(sys.argv) > 3 else "u16"      # u16|u32
DIM_W = sys.argv[4] if len(sys.argv) > 4 else "u8"       # u8|u32
OUT = sys.argv[5] if len(sys.argv) > 5 else r"D:\ue_work\nte.usmap"
LIMIT = int(sys.argv[6]) if len(sys.argv) > 6 else 0
TYPE_W = sys.argv[7] if len(sys.argv) > 7 else "u8"

structs = json.load(open(r"D:\ue_work\usmap_structs.json"))
if LIMIT: structs = structs[:LIMIT]
names = ["None"]; nidx = {"None": 0}
def ni(s):
    if not s: return 0
    if s in nidx: return nidx[s]
    nidx[s] = len(names); names.append(s); return nidx[s]
for s in structs:
    ni(s["name"])
    if s["super"]: ni(s["super"])
    for p in s["props"]:
        pn, ut, sname, inner, dim = p
        ni(pn)
        if ut in (9, 24) and sname: ni(sname)
        if ut == 8 and inner and inner[0] == "struct" and inner[1]: ni(inner[1])
        if ut == 22 and inner:
            for tag, tt, tn in inner:
                if tn and tt in (9, 24): ni(tn)

def W(n, v):
    if n == "u8":  return struct.pack("<B", v)
    if n == "u16": return struct.pack("<H", v)
    return struct.pack("<I", v)

body = bytearray()
body += struct.pack("<I", len(names))
for s in names:
    b = s.encode("utf-8")
    body += W(NAME_LEN, len(b)) + b
body += struct.pack("<I", 0)              # enumCount
body += struct.pack("<I", len(structs))

for s in structs:
    props = s["props"]
    body += struct.pack("<I", ni(s["name"]))
    body += struct.pack("<I", ni(s["super"]) if s["super"] else 0)
    body += W(PROP_W, len(props))
    body += W(PROP_W, len(props))
    for i, (pn, ut, sname, inner, dim) in enumerate(props):
        body += W(IDX_W, i)
        body += W(DIM_W, dim)
        body += struct.pack("<I", ni(pn))
        body += W(TYPE_W, ut)
        if ut == 24:
            body += W(TYPE_W, 0) + struct.pack("<I", ni(sname) if sname else 0)
        elif ut == 9:
            body += struct.pack("<I", ni(sname))
        elif ut == 8:
            it, inn = inner if inner else ("byte", None)
            if it == "struct":
                body += W(TYPE_W, 9) + struct.pack("<I", ni(inn))
            elif it == "object":
                body += W(TYPE_W, 4)
            else:
                body += W(TYPE_W, 0)
        elif ut == 22:
            for tag, tt, tn in (inner if inner else (("mapkey", 0, None), ("mapval", 0, None))):
                body += W(TYPE_W, tt)
                if tt == 9: body += struct.pack("<I", ni(tn) if tn else 0)
                elif tt == 24: body += struct.pack("<B", 0) + struct.pack("<I", ni(tn) if tn else 0)
        elif ut == 23:  # SetProperty: 递归 innerType
            it, inn = inner if inner else ("byte", None)
            if it == "struct":
                body += W(TYPE_W, 9) + struct.pack("<I", ni(inn))
            elif it == "object":
                body += W(TYPE_W, 4)
            else:
                body += W(TYPE_W, 0)

out = bytearray()
out += struct.pack("<H", 0x30C4)
out += struct.pack("<B", 0)
out += struct.pack("<B", 0)
out += struct.pack("<I", len(body))
out += struct.pack("<I", len(body))
out += body
open(OUT, "wb").write(out)
print(f"{OUT}: nameLen={NAME_LEN} prop={PROP_W} idx={IDX_W} dim={DIM_W} -> {len(out):,} B, names={len(names)}, structs={len(structs)}")
