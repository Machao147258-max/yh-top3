# -*- coding: utf-8 -*-
"""反向映射：扫描全 .text 里的 `bl GetPrivateStaticClass`，用 FClassParams+0x00(ctor)
匹配已知类的构造函数，从而拿到 FClassParams+0x28 的属性数组。
"""
import json
import struct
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


def x1_at(off):
    """从 off 往前找 x1 的定义（adrp+add 或 ldr 字面量）"""
    lo = max(0, off - 16 * 4)
    chunk = D[lo:off]
    va0 = off + 0x4000 - len(chunk)
    adrp = {}
    val = None
    for i in md.disasm(chunk, va0):
        p = [x.strip() for x in i.op_str.split(",")] if i.op_str else []
        if i.mnemonic == "adrp" and len(p) == 2:
            adrp[p[0]] = dec_adrp(int.from_bytes(i.bytes, "little"), i.address)
        elif i.mnemonic == "add" and len(p) == 3 and p[0] == "x1" and p[1] in adrp and p[2].startswith("#"):
            val = adrp[p[1]] + int(p[2][1:], 16)
    return val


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


def main():
    n = len(D) // 4
    hits = []
    # 遍历所有 4 字节对齐位置，找 BL 到 GetPrivateStaticClass
    mv = memoryview(D)
    words = struct.unpack_from("<%dI" % (len(D) // 4), D, 0) if False else None
    for i in range(n - 1):
        w = struct.unpack_from("<I", D, i * 4)[0]
        if (w & 0xFC000000) != 0x94000000:
            continue
        imm = w & 0x03FFFFFF
        if imm & 0x02000000:
            imm -= 0x04000000
        pc = i * 4 + 0x4000
        if pc + imm * 4 == BL_FCP:
            hits.append(i * 4)
    print("bl GetPrivateStaticClass sites:", len(hits))
    res = []
    for off in hits:
        fcp = x1_at(off)
        if not fcp:
            continue
        ctor = e.q(fcp + 0x00)
        pa = e.q(fcp + 0x28)
        if not ctor or not pa:
            continue
        res.append((ctor, fcp, pa))
    print("resolved:", len(res))
    return res


if __name__ == "__main__":
    res = main()
    cu = json.load(open(r"D:\ue_work\cu_classes.json", encoding="utf-8"))
    ctor2cls = {c["ctor"]: c["cls"] for c in cu}
    got = {}
    for ctor, fcp, pa in res:
        nm = ctor2cls.get(ctor)
        if nm:
            got[nm] = pa
    print("matched classes:", len(got))
    for nm in ("Material", "Texture2D", "Texture", "StreamableRenderAsset", "SkeletalMesh"):
        pa = got.get(nm)
        print(f"  {nm:24s} pa={pa and hex(pa)}")
        if pa:
            ps = read_props(pa)
            print(f"     props={len(ps)}", [p["n"] for p in ps[:5]])
    json.dump({k: v for k, v in got.items()}, open(r"D:\ue_work\fcp_pa.json", "w"), indent=0)
    print("saved D:\\ue_work\\fcp_pa.json")
