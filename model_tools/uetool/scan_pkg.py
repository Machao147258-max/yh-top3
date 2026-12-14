"""宽扫描: 找 [i+k]=/Script/xxx 的所有位置，看前一格是什么"""
import numpy as np
from elfbase import Elf

e = Elf()
D = e.data
drva, arr = e.qwords(".data.rel.ro")
tva, toff, tsz = e.text
rva, roff, rsz = e.rod
blob = D[roff:roff + rsz]

_b = np.frombuffer(blob, dtype=np.uint8)
starts = np.zeros(rsz, dtype=bool); starts[0] = True; starts[1:] = (_b[:-1] == 0)

def in_ro(v): return (v >= rva) & (v < rva + rsz)
def in_tx(v): return (v >= tva) & (v < tva + tsz)
def str_start(v):
    ok = in_ro(v); idx = np.where(ok)[0]
    if len(idx)==0: return ok
    ok[idx] = starts[(v[idx]-rva).astype(np.int64)]
    return ok

# 找所有 /Script/ 指针位置
m = in_ro(arr) & str_start(arr)
idx = np.nonzero(m)[0]
print(f"rodata 字符串指针 {len(idx):,} 个")
sel = []
for i in idx:
    s = e.cstr(int(arr[i]), 80)
    if s and s.startswith("/Script/"):
        sel.append(i)
print(f"其中 /Script/ {len(sel)} 个")

# 统计这些位置的"前邻"类型
from collections import Counter
pat = Counter()
for i in sel:
    if i < 3: continue
    pre = []
    for k in (1,2,3):
        v = int(arr[i-k])
        if in_tx(v): pre.append("T")
        elif in_ro(v):
            s = e.cstr(v, 40)
            pre.append("R:" + (s if s and len(s)<24 else "?"))
        elif v == 0: pre.append("0")
        else: pre.append("?")
    pat[" | ".join(pre)] += 1
print("\n=== 前邻模式 (i-1 | i-2 | i-3) ===")
for k, v in pat.most_common(15):
    print(f"  {v:4d}  {k}")

# 详细看几个
print("\n=== 详看 6 个 ===")
for i in sel[:6]:
    print(f"\n-- /Script at {drva+i*8:#x}: {e.cstr(int(arr[i]),60)}")
    for k in range(-5, 4):
        va = drva + (i+k)*8
        v = int(arr[i+k])
        sec = e.sec_of(v) if v else None
        s = e.cstr(v, 50) if sec == ".rodata" else None
        print(f"   {va:#x} [{k:+3d}] = {v:#018x} {str(sec):14s} {repr(s) if s else ''}")
