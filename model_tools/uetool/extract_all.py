# -*- coding: utf-8 -*-
"""全量提取 UE5 反射：类 (ConstructUClass) + 结构体 (0x29B07A8)

类构造器签名（实测）:
  ConstructUClass(pkgUTF16, clsUTF16, UClass**, selfThunk, ClassFlags, ?, ?, 0,
                  [sp]=?, [sp+8]=vtblHelper, [sp+0x10]=?, [sp+0x18]=&tmp,
                  [sp+0x20]=(superThunk, ClassWithinStub))
  随后 bl CompileProperties(PropertyArray, count)  -> 属性表与数量

结构体:
  ConstructUScriptStruct(FStructParams*)
  FStructParams: +0x00 ctor, +0x08 super, +0x10 vtableInit, +0x18 name, +0x20 PropertyArray
"""
import json
import numpy as np
import capstone
from elfbase import Elf

e = Elf()
D = e.data
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = False

CU = 0x27F45F8
BS = 0x29B07A8
GPC = 0x29B09FC
COMPILE = 0x2801710

def dec_adrp(w, pc):
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm >= (1 << 20):
        imm -= (1 << 21)
    return (pc & ~0xFFF) + (imm << 12)

def u16str(va, maxc=128):
    o = e.va2off(va)
    if o is None:
        return None
    raw = D[o:o + maxc * 2]
    out = []
    for i in range(0, len(raw) - 1, 2):
        c = raw[i] | (raw[i + 1] << 8)
        if c == 0:
            break
        if c < 0x20 or c > 0x7E:
            return None
        out.append(chr(c))
    return "".join(out) if len(out) >= 2 else None

def asc(va, n=160):
    return e.cstr(va, n)

tva, toff, tsz = e.text
words = np.frombuffer(D, dtype="<u4", count=tsz // 4, offset=toff)
pro = ((words & 0xFFC07FFF) == 0xA9807BFD) | ((words & 0xFFC003FF) == 0xD10003FF)
pva = tva + np.nonzero(pro)[0] * 4

bl = np.load(r"D:\ue_work\bl_sites.npy")
site, tgt = bl[0].astype(np.int64), bl[1].astype(np.int64)

def fnstart(a):
    i = int(np.searchsorted(pva, a, side="right")) - 1
    return int(pva[i]) if i >= 0 else None

def scan(st, stop, maxinsn=900):
    """反汇编 st 起，返回 dict:
       regs: stop 处 x0..x3 / w4..w6 值
       superfunc: stp xA,xB,[sp,#0x20] 的 xA
       prop_array / prop_count: stop 之后首个 bl COMPILE 的 x1 / w2
    """
    o = e.va2off(st)
    if o is None:
        return {}
    pg, val = {}, {}
    res = {"superfunc": None, "prop_array": None, "prop_count": None, "regs": {}}
    passed = False
    for i in md.disasm(D[o:o + maxinsn * 4], st):
        m, ops = i.mnemonic, i.op_str
        p = [x.strip() for x in ops.split(",")] if ops else []
        a = i.address
        if m == "adrp" and len(p) == 2:
            pg[p[0]] = dec_adrp(int.from_bytes(i.bytes, "little"), a)
            val.pop(p[0], None)
        elif m == "add" and len(p) == 3 and p[2].startswith("#"):
            if p[1] in pg:
                val[p[0]] = pg[p[1]] + int(p[2][1:], 16)
            else:
                val.pop(p[0], None)
        elif m == "mov" and len(p) == 2:
            if p[1] in val:
                val[p[0]] = val[p[1]]
            elif p[1].startswith("#"):
                try:
                    val[p[0]] = int(p[1][1:], 0)
                except Exception:
                    val.pop(p[0], None)
            else:
                val.pop(p[0], None)
        elif m == "stp" and "[sp, #0x20]" in ops:
            if len(p) >= 2 and p[0] in val:
                res["superfunc"] = val[p[0]]
        elif m in ("ldr", "ldur", "ldp") and p:
            val.pop(p[0], None)
        elif m == "bl":
            try:
                t = int(i.op_str.lstrip("#"), 16)
            except Exception:
                t = None
            if a == stop:
                res["regs"] = {k: val.get(k) for k in ("x0", "x1", "x2", "x3", "w4", "w5", "w6")}
                passed = True
            elif passed and t == COMPILE:
                res["prop_array"] = val.get("x1")
                res["prop_count"] = val.get("w2")
                break
            for r in ("x0", "x1", "x2", "x3", "x8", "x9", "x10", "x19", "x20", "w2"):
                val.pop(r, None)
        elif m == "ret" and passed:
            break
    return res

def read_props(pa, limit=600, count=None):
    out = []
    for i in range(limit if count is None else min(limit, count)):
        ptr = e.q(pa + i * 8)
        if not ptr:
            break
        np_ = e.q(ptr)
        nm = asc(np_) if np_ else None
        if not nm:
            break
        w18 = e.u32(ptr + 0x18) or 0
        w30 = e.q(ptr + 0x30) or 0
        out.append({"n": nm, "t": w18 & 0x3F, "m": (w18 >> 6) & 0x3,
                    "tc": e.q(ptr + 0x38) or 0, "fn": w30 & 0xFFFFFFFF,
                    "fl": e.q(ptr + 0x10) or 0})
    return out

# ---------- 类 ----------
classes = {}
for s in (int(x) for x, t in zip(site, tgt) if t == CU):
    st = fnstart(s)
    if st is None:
        continue
    r = scan(st, s)
    g = r["regs"]
    cls = u16str(g["x1"]) if g.get("x1") else None
    if not cls:
        continue
    if cls in classes:
        old = classes[cls]
        if len(old["props"]) >= len(rec_props := read_props(r["prop_array"], count=r["prop_count"]) if r["prop_array"] else []):
            continue
    classes[cls] = {
        "kind": "class", "name": cls, "pkg": u16str(g["x0"]) if g.get("x0") else None,
        "ctor": st, "superfunc": r["superfunc"],
        "props": read_props(r["prop_array"], count=r["prop_count"]) if r["prop_array"] else [],
        "array": r["prop_array"], "cnt": r["prop_count"],
    }
print(f"classes {len(classes)}  with props {sum(1 for c in classes.values() if c['props'])}")
for k in ("SkeletalMesh","SkinnedAsset"):
    c=classes.get(k)
    print("DBG",k,c["ctor"] if c else None,hex(c["array"]) if c and c["array"] else None,c["cnt"] if c else None,len(c["props"]) if c else 0)
print("DBG n_cu_sites",sum(1 for t in tgt if t==CU),"n_bs",sum(1 for t in tgt if t==BS))

# ---------- 结构体 ----------
structs = {}
for s in (int(x) for x, t in zip(site, tgt) if t == BS):
    st = fnstart(s)
    if st is None:
        continue
    r = scan(st, s)
    P = r["regs"].get("x1")
    if not P:
        continue
    nv = e.q(P + 0x18)
    nm = asc(nv) if nv else None
    if not nm or not nm.replace("_", "").isalnum() or nm in structs:
        continue
    structs[nm] = {"kind": "struct", "name": nm, "pkg": None, "ctor": st,
                   "superfunc": e.q(P + 0x08),
                   "props": read_props(e.q(P + 0x20))}
print(f"structs {len(structs)}  with props {sum(1 for s in structs.values() if s['props'])}")

# ---------- 名字解析 ----------
ctor2 = {}
for c in classes.values():
    ctor2.setdefault(c["ctor"], c["name"])
for s in structs.values():
    ctor2.setdefault(s["ctor"], s["name"])

fcp2 = {}
for s in (int(x) for x, t in zip(site, tgt) if t == GPC):
    st = fnstart(s)
    if st is None:
        continue
    r = scan(st, s)
    fcp = r["regs"].get("x1")
    if fcp:
        nm = ctor2.get(e.q(fcp))
        if nm:
            fcp2.setdefault(fcp, nm)

def resolve(fn):
    if not fn:
        return None
    cur = fn
    for _ in range(8):
        if cur in ctor2:
            return ctor2[cur]
        o = e.va2off(cur)
        if o is None:
            return None
        ins = list(md.disasm(D[o:o + 8], cur))
        if not ins:
            return None
        i0 = ins[0]
        if i0.mnemonic == "b" and i0.op_str.startswith("#"):
            try:
                cur = int(i0.op_str[1:], 16)
                continue
            except Exception:
                return None
        # getter: 找 bl GPC 取 x1
        for i in md.disasm(D[o:o + 40 * 4], cur):
            if i.mnemonic == "bl":
                try:
                    t = int(i.op_str.lstrip("#"), 16)
                except Exception:
                    t = None
                if t == GPC:
                    pg, val = {}, {}
                    for j in md.disasm(D[o:o + 40 * 4], cur):
                        q = [x.strip() for x in j.op_str.split(",")] if j.op_str else []
                        if j.mnemonic == "adrp" and len(q) == 2:
                            pg[q[0]] = dec_adrp(int.from_bytes(j.bytes, "little"), j.address)
                        elif j.mnemonic == "add" and len(q) == 3 and q[1] in pg and q[2].startswith("#"):
                            val[q[0]] = pg[q[1]] + int(q[2][1:], 16)
                        elif j.mnemonic == "bl":
                            break
                    return fcp2.get(val.get("x1"))
                break
        return None
    return None

out = []
for c in classes.values():
    out.append({"kind": "class", "name": c["name"], "pkg": c["pkg"],
                "super": resolve(c["superfunc"]), "props": c["props"]})
for s in structs.values():
    out.append({"kind": "struct", "name": s["name"], "pkg": None,
                "super": resolve(s["superfunc"]), "props": s["props"]})

json.dump(out, open(r"D:\ue_work\all_types.json", "w", encoding="utf-8"), ensure_ascii=False)
json.dump({str(k): v for k, v in ctor2.items()}, open(r"D:\ue_work\ctors.json", "w", encoding="utf-8"), ensure_ascii=False)
print(f"ctors map {len(ctor2)}")
print(f"written all_types.json total={len(out)}")
for k in ("SkeletalMesh", "SkinnedAsset", "MeshNaniteSettings", "SkeletalMeshLODInfo",
          "MarkerSyncData", "BoxSphereBounds", "Object", "MeshComponent"):
    r = next((x for x in out if x["name"] == k), None)
    print(f"  {k:22s} {'OK ' if r else 'MISS'} super={str(r['super']) if r else '-':22s} props={len(r['props']) if r else 0}")
