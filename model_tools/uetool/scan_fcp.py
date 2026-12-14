"""暴力扫 FClassParams: [code, code, ClassName, PackageName(/Script/)]"""
import numpy as np
from elfbase import Elf

e = Elf()
D = e.data
drva, arr = e.qwords(".data.rel.ro")
n = len(arr)

tva, toff, tsz = e.text
rva, roff, rsz = e.rod

def in_text(v):
    return (v >= tva) & (v < tva + tsz)

def in_rodata(v):
    return (v >= rva) & (v < rva + rsz)

# 预计算 rodata 中哪些偏移是字符串起点（前一字节为 0）
blob = D[roff:roff + rsz]
starts = np.zeros(rsz, dtype=bool)
starts[0] = True
starts[1:] = (blob[:-1] == 0)

def is_str_start(v):
    """向量化：v 落在 rodata 且是字符串起点"""
    ok = in_rodata(v)
    idx = np.where(ok)[0]
    if len(idx) == 0:
        return ok
    rel = (v[idx] - rva).astype(np.int64)
    ok[idx] = starts[rel]
    return ok

print("=== 模式: [i]=text, [i+1]=text, [i+2]=rodata_str, [i+3]=rodata_str(/Script/) ===")
a0, a1, a2, a3 = arr[:-3], arr[1:-2], arr[2:-1], arr[3:]

m = in_text(a0) & in_text(a1) & is_str_start(a2) & is_str_start(a3)
idx = np.nonzero(m)[0]
print(f"候选 {len(idx)} 处")

hits = []
for i in idx:
    cn = e.cstr(int(a2[i]), 80)
    pn = e.cstr(int(a3[i]), 80)
    if cn and pn and pn.startswith("/Script/"):
        hits.append((drva + int(i) * 8, cn, pn))

print(f"通过校验 {len(hits)} 处")
print("\n前 25 个：")
for pos, cn, pn in hits[:25]:
    print(f"  {pos:#012x}  {cn:42s} {pn}")

# 存盘
import json
json.dump([{"pos": p, "cls": c, "pkg": k} for p, c, k in hits],
          open(r"D:\ue_work\classparams.json", "w"), indent=0)
print(f"\n已写 D:\\ue_work\\classparams.json ({len(hits)} 条)")
