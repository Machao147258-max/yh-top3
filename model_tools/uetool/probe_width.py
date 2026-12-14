"""按候选宽度解析 body，找出能精确消耗完且索引合法的组合"""
import json, struct

structs = json.load(open(r"D:\ue_work\usmap_structs.json"))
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
    if n == "u8": return struct.pack("<B", v)
    if n == "u16": return struct.pack("<H", v)
    return struct.pack("<I", v)

def build(pw, iw, dw):
    body = bytearray()
    body += struct.pack("<I", len(names))
    for s in names:
        b = s.encode("utf-8"); body += bytes([len(b)]) + b
    body += struct.pack("<I", 0)
    body += struct.pack("<I", len(structs))
    for s in structs:
        props = s["props"]
        body += struct.pack("<I", ni(s["name"]))
        body += struct.pack("<I", ni(s["super"]) if s["super"] else 0)
        body += W(pw, len(props)) + W(pw, len(props))
        for i, (pn, ut, sname, inner, dim) in enumerate(props):
            body += W(iw, i) + W(dw, dim) + struct.pack("<I", ni(pn)) + bytes([ut])
            if ut == 24:
                body += bytes([0]) + struct.pack("<I", ni(sname) if sname else 0)
            elif ut == 9:
                body += struct.pack("<I", ni(sname))
            elif ut in (8, 23):
                it, inn = inner if inner else ("byte", None)
                if it == "struct": body += bytes([9]) + struct.pack("<I", ni(inn))
                elif it == "object": body += bytes([4])
                else: body += bytes([0])
            elif ut == 22:
                for tag, tt, tn in (inner if inner else (("k", 0, None), ("v", 0, None))):
                    body += bytes([tt])
                    if tt == 9: body += struct.pack("<I", ni(tn) if tn else 0)
                    elif tt == 24: body += bytes([0]) + struct.pack("<I", ni(tn) if tn else 0)
    return bytes(body)

def parse(body, pw, iw, dw):
    """按 CUE4Parse 逻辑解析，返回 (ok, 消耗位置, 错误)"""
    p = 0; n = len(body)
    def rd(fmt, size):
        nonlocal p
        if p + size > n: raise ValueError(f"越界 p={p}")
        v = struct.unpack_from(fmt, body, p)[0]; p += size; return v
    nc = rd("<I", 4)
    if nc > 200000: raise ValueError(f"nameCount={nc}")
    lut = []
    for _ in range(nc):
        l = rd("<B", 1)
        if p + l > n: raise ValueError(f"name越界 p={p} l={l}")
        lut.append(body[p:p+l].decode("utf-8", "replace")); p += l
    ec = rd("<I", 4)
    sc = rd("<I", 4)
    if sc > 100000: raise ValueError(f"structCount={sc}")
    for _ in range(sc):
        a = rd("<I", 4); b = rd("<I", 4)
        if a >= len(lut) or b >= len(lut): raise ValueError(f"索引越界 a={a} b={b} lut={len(lut)}")
        pc = rd("<I" if pw == "u32" else "<H" if pw == "u16" else "<B", {"u32":4,"u16":2,"u8":1}[pw])
        spc = rd("<I" if pw == "u32" else "<H" if pw == "u16" else "<B", {"u32":4,"u16":2,"u8":1}[pw])
        for _ in range(spc):
            rd("<I" if iw == "u32" else "<H" if iw == "u16" else "<B", {"u32":4,"u16":2,"u8":1}[iw])
            rd("<I" if dw == "u32" else "<H" if dw == "u16" else "<B", {"u32":4,"u16":2,"u8":1}[dw])
            nm = rd("<I", 4)
            if nm >= len(lut): raise ValueError(f"prop名越界 {nm}")
            t = rd("<B", 1)
            if t == 24: rd("<B", 1); rd("<I", 4)
            elif t == 9: rd("<I", 4)
            elif t in (8, 23):
                it = rd("<B", 1)
                if it == 9: rd("<I", 4)
            elif t == 22:
                for _k in range(2):
                    kt = rd("<B", 1)
                    if kt == 9: rd("<I", 4)
                    elif kt == 24: rd("<B", 1); rd("<I", 4)
    return p, n

for pw in ("u16", "u32"):
    for iw in ("u16", "u32"):
        for dw in ("u8", "u16", "u32"):
            try:
                body = build(pw, iw, dw)
            except struct.error as ex:
                print(f"prop={pw:3s} idx={iw:3s} dim={dw:3s} -> BUILD-ERR {ex}")
                continue
            try:
                p, n = parse(body, pw, iw, dw)
                flag = "EXACT" if p == n else f"剩余{n-p}"
                print(f"prop={pw:3s} idx={iw:3s} dim={dw:3s} -> {flag}  (size {n:,})")
            except Exception as ex:
                print(f"prop={pw:3s} idx={iw:3s} dim={dw:3s} -> ERR {ex}")
