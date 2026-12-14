"""全量扫描 StaticClass 模式：找所有 bl GetPrivateStaticClass，回溯 x1 = FClassParams"""
import numpy as np, struct
from elfbase import Elf

e = Elf()
D = e.data
tva, toff, tsz = e.text
n_insn = tsz // 4

insn = np.frombuffer(D, dtype="<u4", count=n_insn, offset=toff)

# bl: bits[31:26] == 0b100101
is_bl = (insn & 0xFC000000) == 0x94000000
print(f"bl 指令 {is_bl.sum():,} / {n_insn:,}")

# 计算目标
idx = np.nonzero(is_bl)[0]
imm26 = (insn[idx] & 0x03FFFFFF).astype(np.int64)
imm26 = np.where(imm26 >= (1 << 25), imm26 - (1 << 26), imm26)
pc = tva + idx.astype(np.int64) * 4
target = pc + imm26 * 4

TARGET = 0x29b09fc  # GetPrivateStaticClass
hit = idx[target == TARGET]
print(f"bl GetPrivateStaticClass @ {TARGET:#x}: {len(hit)} 处")

def get_insn(i):
    if i < 0 or i >= n_insn: return None
    return int(insn[i])

def decode_adrp(w, pc_va):
    """adrp: 返回目标页基址"""
    immlo = (w >> 29) & 0x3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm >= (1 << 20): imm -= (1 << 21)
    return (pc_va & ~0xFFF) + (imm << 12)

def decode_add_imm(w):
    """add xd, xn, #imm -> (rd, rn, imm)"""
    rd = w & 0x1F
    rn = (w >> 5) & 0x1F
    imm = (w >> 10) & 0xFFF
    if (w >> 22) & 0x1:
        imm <<= 12
    return rd, rn, imm

def decode_ldr_imm(w):
    """ldr xt, [xn, #imm] -> (rt, rn, imm)"""
    rt = w & 0x1F
    rn = (w >> 5) & 0x1F
    imm = ((w >> 10) & 0xFFF) * 8
    return rt, rn, imm

results = []
for i in hit:
    va = tva + int(i) * 4
    # 往前找 adrp x1 + add x1,x1,#imm（最多 8 条）
    fcp = None
    adrp_x1 = None
    for k in range(1, 9):
        w = get_insn(int(i) - k)
        if w is None: break
        if (w & 0x9F00001F) == 0x91000001:  # add x1, x1, #imm
            rd, rn, imm = decode_add_imm(w)
            if rd == 1 and rn == 1:
                # 再往前找 adrp x1
                for k2 in range(k + 1, k + 6):
                    w2 = get_insn(int(i) - k2)
                    if w2 is None: break
                    if (w2 & 0x9F00001F) == 0x90000001:  # adrp x1
                        adrp_x1 = decode_adrp(w2, tva + (int(i) - k2) * 4)
                        fcp = adrp_x1 + imm
                        break
                break
    results.append((va, fcp))

valid = [(v, f) for v, f in results if f]
print(f"解析出 FClassParams 的: {len(valid)}")
print("\n前 15 个：")
for v, f in valid[:15]:
    pkg = e.cstr(e.q(f + 8) or 0, 60)
    cls = e.cstr(e.q(f + 16) or 0, 60)
    print(f"  StaticClass={v:#x}  FClassParams={f:#x}  [+8]={pkg!r}  [+16]={cls!r}")

import json
json.dump([{"sc": v, "fcp": f} for v, f in valid], open(r"D:\ue_work\staticclasses.json", "w"))
print(f"\n已写 D:\\ue_work\\staticclasses.json ({len(valid)} 条)")
