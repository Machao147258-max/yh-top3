"""生成 UE5 usmap（version 3, 无压缩）
数据源: D:\\ue_work\\reflect.json + libUnreal.so 反汇编
"""
import sys, json, struct, io
sys.path.insert(0, r"C:\Users\20751\Desktop\异环\uetool")
import capstone
from elfbase import Elf

e = Elf(); D = e.data
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

BL_CLASS = 0x29b09fc
BL_STRUCT = 0x29b07a8

def dec_adrp(w, pc):
    immlo = (w >> 29) & 3; immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm >= (1 << 20): imm -= (1 << 21)
    return (pc & ~0xFFF) + (imm << 12)

_ctor_cache = {}

def analyze_ctor(va, maxinsn=56):
    """返回 (kind, name, params_ptr)  kind: 'class'|'struct'|None"""
    if va in _ctor_cache: return _ctor_cache[va]
    o = e.va2off(va)
    if o is None:
        _ctor_cache[va] = (None, None, None); return _ctor_cache[va]
    adrp = {}; xr = {}; kind = None; blt = None
    for i in md.disasm(D[o:o + maxinsn * 4], va):
        p = [x.strip() for x in i.op_str.split(",")] if i.op_str else []
        w = int.from_bytes(i.bytes, "little")
        if i.mnemonic == "adrp" and len(p) == 2:
            adrp[p[0]] = dec_adrp(w, i.address)
        elif i.mnemonic == "add" and len(p) == 3 and p[1] in adrp and p[2].startswith("#"):
            xr[p[0]] = adrp[p[1]] + int(p[2][1:], 16)
        elif i.mnemonic == "bl":
            blt = i.op_str.lstrip("#")
            try: blt = int(blt, 16)
            except Exception: blt = None
            break
    name = None
    if blt == BL_CLASS:
        kind = "class"
        t = xr.get("x1")
        if t: name = _u16(t) or _asc(t)
    elif blt == BL_STRUCT:
        kind = "struct"
        t = xr.get("x1")
        if t:
            nv = e.q(t + 0x18)
            name = _asc(nv) if nv else None
    else:
        # 可能是包装函数，看 x1 是否指向 FStructParams
        t = xr.get("x1")
        if t:
            nv = e.q(t + 0x18)
            s = _asc(nv) if nv else None
            if s and s.isidentifier(): kind = "struct"; name = s
    _ctor_cache[va] = (kind, name, xr.get("x1"))
    return _ctor_cache[va]

def _u16(va, n=96):
    o = e.va2off(va)
    if o is None: return None
    raw = D[o:o + n * 2]; out = []
    for i in range(0, len(raw) - 1, 2):
        c = raw[i] | (raw[i + 1] << 8)
        if c == 0: break
        if c < 0x20 or c > 0x7E: return None
        out.append(chr(c))
    return "".join(out) if len(out) >= 2 else None

def _asc(va, n=160):
    return e.cstr(va, n)

# so EPropertyGenFlags -> usmap EPropertyType
# 实测: 3=int 10=float 12=bool 14=weakobj 18=obj 22=array 25=struct 30=enum
TYPEMAP = {
    0: 0,    # Byte
    1: 0,    # Byte
    2: 21,   # Int8
    3: 2,    # Int
    4: 19,   # Int64
    5: 18,   # UInt16
    6: 17,   # UInt32
    7: 16,   # UInt64
    8: 2,    # UnsizedInt
    9: 17,   # UnsizedUInt
    10: 3,   # Float
    11: 7,   # Double
    12: 1,   # Bool
    13: 15,  # SoftObject
    14: 14,  # WeakObject
    15: 15,  # LazyObject
    16: 4,   # Object
    17: 29,  # Class
    18: 4,   # Object (实测)
    19: 12,  # Interface
    20: 5,   # Name
    21: 10,  # Str
    22: 8,   # Array (实测)
    23: 22,  # Map
    24: 23,  # Set
    25: 9,   # Struct (实测)
    26: 6,   # Delegate
    27: 30,  # InlineMulticastDelegate
    28: 13,  # SparseMulticastDelegate
    29: 11,  # Text
    30: 24,  # Enum (实测)
}

classes = json.load(open(r"D:\ue_work\reflect.json"))
print(f"输入类 {len(classes)}")

# 名字表
names = [None]  # index 0 = None
name_idx = {}
def ni(s):
    if not s: return 0
    if s in name_idx: return name_idx[s]
    name_idx[s] = len(names)
    names.append(s)
    return name_idx[s]

ni("None")

# 先建类名索引
cls_by_name = {}
for c in classes:
    if c["cls"] and c["props"]:
        cls_by_name.setdefault(c["cls"], c)

print(f"有属性类名 {len(cls_by_name)}")

# 处理属性
def build_props(c):
    """返回 [(name, usmap_type, structname, innertype, arraydim)]"""
    out = []
    last_by_name = {}
    for p in c["props"]:
        t = p["t"]; tc = p["tc"]
        kind = nm = None
        if tc:
            kind, nm, _ = analyze_ctor(tc)
        # 去重：同名保留后面的（FProperty），但记录前者的类型供 Array 用
        last_by_name[p["n"]] = (t, kind, nm)
    # 过滤 UE 内部生成的 _Key / _Value 影子属性
    cleaned = {n: v for n, v in last_by_name.items()
               if not (n.endswith("_Key") or n.endswith("_Value"))}
    for n, (t, kind, nm) in cleaned.items():
        ut = TYPEMAP.get(t, 0xFF)
        structname = None
        inner = None
        if ut == 9:      # StructProperty
            structname = nm
            if not structname: continue
        elif ut in (8, 23):    # ArrayProperty / SetProperty
            if kind == "struct" and nm:
                inner = ("struct", nm)
            elif kind == "class" and nm:
                inner = ("object", nm)
            else:
                inner = ("byte", None)
        elif ut == 22:   # MapProperty: key/value 类型从 _Key/_Value 影子属性推断
            k = last_by_name.get(n + "_Key")
            v = last_by_name.get(n + "_Value")
            kt = TYPEMAP.get(k[0], 0) if k else 0
            vt = TYPEMAP.get(v[0], 0) if v else 0
            inner = (("mapkey", kt, k[2] if k else None),
                     ("mapval", vt, v[2] if v else None))
        elif ut == 4:    # ObjectProperty
            structname = nm
        elif ut == 24:   # EnumProperty
            structname = nm or "None"
        if ut == 0xFF:   # 未知
            continue
        out.append((n, ut, structname, inner, 1))
    return out

# 生成 struct 列表
structs = []
skipped = 0
for cname, c in cls_by_name.items():
    props = build_props(c)
    if not props:
        skipped += 1
        continue
    structs.append({"name": cname, "super": None, "props": props})

print(f"生成 struct {len(structs)} (跳过 {skipped})")

# 父类推断：属性名集合包含
print("推断父类...")
propset = {s["name"]: set(p[0] for p in s["props"]) for s in structs}
inv = {}
for s in structs:
    for p in propset[s["name"]]:
        inv.setdefault(p, set()).add(s["name"])

order = sorted(structs, key=lambda s: -len(s["props"]))
assigned = 0
for s in order:
    ps = propset[s["name"]]
    if not ps: continue
    # 候选 = 所有属性都在 ps 里的其他类
    cand = None
    it = iter(ps)
    try:
        first = next(it)
        cand = set(inv.get(first, ()))
    except StopIteration:
        continue
    for p in ps:
        cand &= inv.get(p, set())
        if not cand: break
    cand.discard(s["name"])
    # 只保留属性数 < 自己的，且 >= 自己 30% 的
    best = None; bestn = -1
    for x in cand:
        nx = len(propset[x])
        if nx < len(ps) and nx > bestn and nx >= len(ps) * 0.3:
            best = x; bestn = nx
    if best:
        s["super"] = best
        assigned += 1

print(f"推断出父类 {assigned}/{len(structs)}")
# 检查已知
for s in structs:
    if s["name"] in ("SkinnedMeshComponent", "SkeletalMesh", "SkinnedAsset", "MeshComponent"):
        print(f"  {s['name']:26s} super={s['super']} props={len(s['props'])}")

json.dump(structs, open(r"D:\ue_work\usmap_structs.json", "w"))
print("已写 D:\\ue_work\\usmap_structs.json")
