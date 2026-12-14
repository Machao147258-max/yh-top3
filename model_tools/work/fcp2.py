# -*- coding: utf-8 -*-
"""从 Z_Construct 函数里找 GetPrivateStaticClass 调用，读出 FClassParams->PropertyArray。

用于补齐 extract_reflect.py 漏掉的类（例如 Texture2D）。
"""
import json
import sys
import capstone
from elfbase import Elf

BL_FCP = 0x29B09FC
e = Elf()
D = e.data
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = False


def dec_adrp(w, pc):
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm >= (1 << 20):
        imm -= (1 << 21)
    return (pc & ~0xFFF) + (imm << 12)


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
        w30 = e.u32(ptr + 0x30) or 0
        out.append({"n": nm, "t": w18 & 0x3F, "tc": e.q(ptr + 0x38) or 0,
                    "fl": e.q(ptr + 0x10) or 0, "dim": (w30 & 0xFF) or 1})
    return out


def find_fcp(func, maxinsn=400):
    """返回 (fcp_addr, x1_reg_value)"""
    o = e.va2off(func)
    if o is None:
        return None
    adrp, xr, x1 = {}, {}, None
    n = 0
    for i in md.disasm(D[o:o + maxinsn * 4], func):
        n += 1
        p = [x.strip() for x in i.op_str.split(",")] if i.op_str else []
        if i.mnemonic == "adrp" and len(p) == 2:
            adrp[p[0]] = dec_adrp(int.from_bytes(i.bytes, "little"), i.address)
        elif i.mnemonic == "add" and len(p) == 3 and p[1] in adrp and p[2].startswith("#"):
            xr[p[0]] = adrp[p[1]] + int(p[2][1:], 16)
        elif i.mnemonic == "bl":
            try:
                tgt = int(i.op_str.lstrip("#"), 16)
            except Exception:
                tgt = None
            if tgt == BL_FCP:
                return xr.get("x1")
    return None


cu = json.load(open(r"D:\ue_work\cu_classes.json", encoding="utf-8"))
by = {c["cls"]: c for c in cu}
for nm in ("Material", "Texture2D", "Texture", "StreamableRenderAsset"):
    c = by.get(nm)
    if not c:
        print(nm, "NOT IN cu")
        continue
    fcp = find_fcp(c["ctor"])
    print(f"{nm:24s} ctor={c['ctor']:#x} fcp={fcp and hex(fcp)}")
    if fcp:
        pa = e.q(fcp + 0x28)
        ps = read_props(pa) if pa else []
        print(f"   pa={pa and hex(pa)} props={len(ps)}")
        for p in ps[:6]:
            print("     ", p["n"], "t=", p["t"], "dim=", p["dim"])
