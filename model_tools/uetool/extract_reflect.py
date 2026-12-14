"""从 libUnreal.so 提取完整 UE5 反射表 -> JSON
每个 FClassParams:
  +0x00 = Z_Construct_UClass_X  (参数: x0=包路径UTF16, x1=类名UTF16, x3=父类Z_Construct)
  +0x28 = PropertyArray (FPropertyParamsBase* 数组, 以 nullptr 结尾)
属性记录:
  +0x00 = NameUTF8
  +0x08 = TypeNameUTF8 (0=无)
  +0x10 = PropertyFlags(u32)
  +0x14 = u16 ?, u16 Offset
  +0x18 = u32 TypeAndModifiers, u32 const
         TypeAndModifiers & 0x3F = EPropertyGenFlags, 0x40 = TObjectPtr
  +0x30 = 类型 FName packed
  +0x38 = 类型 Z_Construct (0=无)
"""
import sys, json, struct
sys.path.insert(0, r"C:\Users\20751\Desktop\异环\uetool")
import numpy as np
import capstone
from elfbase import Elf

e = Elf()
D = e.data
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = False

def cstr(va, n=200):
    return e.cstr(va, n)

def utf16(va, maxc=96):
    o = e.va2off(va)
    if o is None: return None
    raw = D[o:o + maxc * 2]
    out = []
    for i in range(0, len(raw) - 1, 2):
        c = raw[i] | (raw[i + 1] << 8)
        if c == 0: break
        if c < 0x20 or c > 0x7E: return None
        out.append(chr(c))
    return "".join(out) if len(out) >= 2 else None

def decode_adrp(w, pc):
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm >= (1 << 20): imm -= (1 << 21)
    return (pc & ~0xFFF) + (imm << 12)

def analyze_ctor(va, maxinsn=48):
    """反汇编 Z_Construct 函数，返回 (pkg, cls, parent_ctor)"""
    o = e.va2off(va)
    if o is None: return None, None, None
    code = D[o:o + maxinsn * 4]
    adrp = {}
    pkg = cls = parent = None
    # 记录 x0/x1 的最终值
    xreg = {}
    for i in md.disasm(code, va):
        m, ops = i.mnemonic, i.op_str
        parts = [x.strip() for x in ops.split(",")] if ops else []
        if m == "adrp" and len(parts) == 2:
            try:
                adrp[parts[0]] = decode_adrp(i.bytes[0] | (i.bytes[1] << 8) | (i.bytes[2] << 16) | (i.bytes[3] << 24), i.address)
            except Exception:
                pass
        elif m == "add" and len(parts) == 3 and parts[1] in adrp and parts[2].startswith("#"):
            try:
                tgt = adrp[parts[1]] + int(parts[2][1:], 16)
                if parts[0] in ("x0", "x1", "x3", "x2"):
                    xreg[parts[0]] = tgt
            except Exception:
                pass
        elif m == "bl":
            break
    # x0 = 包路径, x1 = 类名, x3 = 父类
    if "x0" in xreg:
        s = utf16(xreg["x0"])
        if s and s.startswith("/Script/"): pkg = s
        else:
            a = cstr(xreg["x0"], 80)
            if a and a.startswith("/Script/"): pkg = a
    if "x1" in xreg:
        s = utf16(xreg["x1"])
        if s: cls = s
        else:
            a = cstr(xreg["x1"], 80)
            if a and a.isidentifier(): cls = a
    if "x3" in xreg:
        parent = xreg["x3"]
    return pkg, cls, parent

def read_props(pa, limit=400):
    props = []
    for i in range(limit):
        ptr = e.q(pa + i * 8)
        if not ptr: break
        np_ = e.q(ptr)
        name = cstr(np_) if np_ else None
        if not name: break
        tname_ptr = e.q(ptr + 8)
        tname = cstr(tname_ptr) if tname_ptr else None
        w18 = e.u32(ptr + 0x18) or 0
        typ = w18 & 0x3F
        mod = (w18 >> 6) & 0x3
        w30 = e.q(ptr + 0x30) or 0
        tc = e.q(ptr + 0x38) or 0
        props.append({
            "n": name, "t": typ, "m": mod, "tn": tname,
            "fn": w30 & 0xFFFFFFFF, "tc": tc,
        })
    return props

sc = json.load(open(r"D:\ue_work\staticclasses.json"))
print(f"fcp 总数 {len(sc)}")

ctors = {}
classes = []
seen = set()
for rec in sc:
    fcp = rec["fcp"]
    if fcp in seen: continue
    seen.add(fcp)
    ctor = e.q(fcp)
    if not ctor: continue
    if ctor not in ctors:
        ctors[ctor] = analyze_ctor(ctor)
    pkg, cls, parent = ctors[ctor]
    if not cls: continue
    classes.append({"fcp": fcp, "ctor": ctor, "pkg": pkg, "cls": cls,
                    "parent_ctor": parent, "pa": e.q(fcp + 0x28)})

print(f"解析出类 {len(classes)}")
named = sum(1 for c in classes if c["cls"])
print(f"有类名 {named}")

# 建立 ctor -> 类名，用于父类解析
ctor2cls = {c["ctor"]: c["cls"] for c in classes}

# 读属性
for c in classes:
    c["props"] = read_props(c["pa"]) if c["pa"] else []
    pc = c["parent_ctor"]
    c["parent"] = ctor2cls.get(pc) if pc else None

# 统计
withm = [c for c in classes if c["props"]]
print(f"有属性的类 {len(withm)}")
print("\n前 20 个:")
for c in classes[:20]:
    print(f"  {c['cls']:34s} parent={str(c['parent']):28s} props={len(c['props'])}")

# 检查 SkinnedMeshComponent
for c in classes:
    if c["cls"] in ("SkinnedMeshComponent", "SkeletalMesh", "SkinnedAsset", "MeshComponent"):
        print(f"\n[{c['cls']}] parent={c['parent']} props={len(c['props'])}")
        for p in c["props"][:8]:
            print(f"    {p['n']:32s} type={p['t']:2d} mod={p['m']} tn={p['tn']}")

json.dump(classes, open(r"D:\ue_work\reflect.json", "w"))
print(f"\n已写 D:\\ue_work\\reflect.json")
