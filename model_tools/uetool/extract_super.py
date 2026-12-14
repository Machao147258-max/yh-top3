# -*- coding: utf-8 -*-
"""
从 Z_Construct_UClass_X 反汇编提取父类。

模式（实测）：
  z = FClassParams+0x00  (Z_Construct 地址)
  z 内: adrp x10,#..; add x10,#..; ... stp x10, x9, [sp,#0x20]
        x10 = super thunk, x9 = 0x277fb10 (固定 ClassWithin 桩)
        随后 bl #0x27f45f8 (ConstructUClass)

  super thunk 形如:  b <Z_Construct_of_parent>      -> 跟一层
                     或直接就是 Z_Construct
                     或 mov x0,xzr; ret              -> 无父类

  到达父类 Z_Construct 后，找它 bl ConstructUClass 前的 x1 = 父类名 (UTF-16 TCHAR*)
"""
import sys
import json
import struct

sys.path.insert(0, r"C:\Users\20751\Desktop\异环\uetool")
from elfbase import Elf
import capstone

e = Elf()
D = e.data
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = False

CONSTRUCT_UCLASS = 0x27F45F8
CLASS_WITHIN = 0x277FB10

r = json.load(open(r"D:\ue_work\reflect.json", encoding="utf-8"))
print(f"classes {len(r)}")


def q(va):
    o = e.va2off(va)
    return struct.unpack_from("<Q", D, o)[0] if o is not None else None


def u16str(va):
    o = e.va2off(va)
    if o is None or o < 0x1000:
        return None
    end = o
    while end + 1 < len(D) and D[end:end + 2] != b"\x00\x00" and end - o < 300:
        end += 2
    if end == o:
        return None
    try:
        t = D[o:end].decode("utf-16-le")
    except Exception:
        return None
    return t if t and t.isprintable() else None


def dis(va, nbytes=320):
    o = e.va2off(va)
    if o is None:
        return []
    return list(md.disasm(D[o:o + nbytes], va))


def resolve_target(op):
    """'#0x592807c' -> int"""
    s = op.strip()
    if s.startswith("#"):
        s = s[1:]
    try:
        return int(s, 16)
    except Exception:
        return None


def analyze_zc(z):
    """返回 (super_thunk, class_name, found_construct)"""
    regs = {}
    super_thunk = None
    cls_name = None
    for ins in dis(z):
        mn, op = ins.mnemonic, ins.op_str
        if mn == "adrp":
            parts = op.split(", ")
            try:
                regs[parts[0]] = int(parts[1].lstrip("#"), 16)
            except Exception:
                pass
        elif mn == "add" and op.count(",") == 2:
            p = [x.strip() for x in op.split(",")]
            if p[1] in regs:
                try:
                    regs[p[0]] = regs[p[1]] + int(p[2].lstrip("#"), 0)
                except Exception:
                    pass
        elif mn == "stp" and "[sp, #0x20]" in op:
            p = [x.strip() for x in op.split(",")]
            if len(p) >= 2:
                super_thunk = regs.get(p[0])
        elif mn == "mov" and op.count(",") == 1:
            p = [x.strip() for x in op.split(",")]
            if p[1] in regs:
                regs[p[0]] = regs[p[1]]
        elif mn in ("bl", "b"):
            t = resolve_target(op)
            if t == CONSTRUCT_UCLASS:
                # 类名在 x1
                cls_name = u16str(regs.get("x1")) if regs.get("x1") else None
                break
    return super_thunk, cls_name


def name_from_zc(va):
    """从一个 Z_Construct 地址取类名（可能要先跟 b 跳转）"""
    cur = va
    for _ in range(5):
        ins = dis(cur, 8)
        if not ins:
            return None
        first = ins[0]
        if first.mnemonic == "b":
            t = resolve_target(first.op_str)
            if t is None:
                return None
            cur = t
            continue
        break
    _, name = analyze_zc(cur)
    return name


out = {}
miss = 0
noparent = 0
for x in r:
    cls = x["cls"]
    z = q(x["fcp"])
    if not z:
        miss += 1
        continue
    thunk, _ = analyze_zc(z)
    if not thunk:
        miss += 1
        continue
    # 无父类桩
    if thunk == 0x24E2774 or thunk == 0:
        noparent += 1
        out[cls] = None
        continue
    par = name_from_zc(thunk)
    out[cls] = par
    if par is None:
        miss += 1

print(f"resolved {sum(1 for v in out.values() if v)} / {len(out)}  noparent={noparent} miss={miss}")
# 抽样
for k in ("SkeletalMesh", "SkinnedMeshComponent", "SkeletalMeshComponent", "Skeleton", "AnimSequence", "StaticMesh", "MaterialInterface", "UserDefinedStruct"):
    if k in out:
        print(f"  {k:26s} -> {out[k]}")
json.dump(out, open(r"D:\ue_work\super_map.json", "w", encoding="utf-8"), ensure_ascii=False, indent=0)
print("written D:\\ue_work\\super_map.json")
