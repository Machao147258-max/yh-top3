# -*- coding: utf-8 -*-
"""扫描 .data.rel.ro，找出所有“属性指针数组”(FProperty**)，用于补齐
没有 FClassParams 记录（GetPrivateStaticClass 被内联）的类，如 Texture2D。

FProperty 对象特征（实测）:
  +0x00 名字指针 -> .rodata 可打印标识符
  +0x08 类型名指针(常为空)
  +0x10 PropertyFlags (u64)
  +0x18 u32: 低 6 位 = EPropertyGenFlags
  +0x30 u32: 低字节 = ArrayDim，高位 = 类内偏移
  +0x38 Z_Construct 函数
"""
import numpy as np
import pickle
from elfbase import Elf

e = Elf()
dr_va, dr_off, dr_sz = e.drr
ro_va, ro_off, ro_sz = e.rod

drb = np.frombuffer(e.data, dtype=np.uint8, count=dr_sz, offset=dr_off)
ro = np.frombuffer(e.data, dtype=np.uint8, count=ro_sz, offset=ro_off)
arr = np.frombuffer(e.data, dtype="<u8", count=dr_sz // 8, offset=dr_off)
n = len(arr)
print(f"dr qwords {n:,}  ro_sz {ro_sz:,}")

# 1) 每个 qword 指向 dr 内且 8 对齐
in_dr = (arr >= dr_va) & (arr < dr_va + dr_sz) & ((arr - dr_va) % 8 == 0)
idx = np.where(in_dr, (arr - dr_va) // 8, 0).astype(np.int64)
idx = np.clip(idx, 0, n - 1)

# 2) 该目标对象的 +0 字段是否指向 .rodata
nameptr = arr[idx]
in_ro = (nameptr >= ro_va) & (nameptr < ro_va + ro_sz)
nidx_ro = np.where(in_ro, nameptr - ro_va, 0).astype(np.int64)
nidx_ro = np.clip(nidx_ro, 0, ro_sz - 1)
first = ro[nidx_ro]

ident0 = ((first >= 48) & (first <= 57)) | ((first >= 65) & (first <= 90)) | \
         ((first >= 97) & (first <= 122)) | (first == 95)

# 3) 前 6 字节都必须是标识符字符或 0 终止
ok6 = np.ones(n, dtype=bool)
for k in range(1, 7):
    kk = np.clip(nidx_ro + k, 0, ro_sz - 1)
    c = ro[kk]
    ok6 &= (c == 0) | ((c >= 48) & (c <= 57)) | ((c >= 65) & (c <= 90)) | \
           ((c >= 97) & (c <= 122)) | (c == 95)

# 4) type 合法
off18 = np.clip(idx * 8 + 0x18, 0, len(drb) - 1)
t0 = drb[off18] & 0x3F
okt = t0 <= 33

ok = in_dr & in_ro & ident0 & ok6 & okt
print(f"FProperty 候选项 {int(ok.sum()):,}")

# 5) 找连续段（长度>=2）
b = ok.astype(np.int8)
d = np.diff(np.concatenate(([0], b, [0])))
st = np.nonzero(d == 1)[0]
en = np.nonzero(d == -1)[0]
lens = en - st
print(f"连续段总数 {len(st):,}  长度>=2 {int((lens >= 2).sum()):,} "
      f"长度>=4 {int((lens >= 4).sum()):,}  最长 {int(lens.max())}")

sel = np.nonzero(lens >= 2)[0]
segs = []
for k in sel:
    s, L = int(st[k]), int(lens[k])
    base = dr_va + s * 8
    names = []
    for j in range(min(L, 400)):
        ptr = int(arr[s + j])
        names.append(e.cstr(int(arr[(ptr - dr_va) // 8]), 64))
    segs.append((base, L, names))

print(f"导出段 {len(segs):,}")
with open(r"D:\ue_work\proparrays.pkl", "wb") as f:
    pickle.dump(segs, f)

# 自我校验: 已知 pa
known = {0xc410bd0: "SkeletalMesh", 0xc39aad8: "MaterialInstance"}
for pa, nm in known.items():
    hit = [s for s in segs if s[0] == pa]
    print(f"校验 {nm} pa={pa:#x} -> {hit[0][1] if hit else 'MISS'} 首项 {hit[0][2][:3] if hit else ''}")

# 找 Texture 家族相关段
for key in ("PrivatePlatformData", "StreamingIndex", "FirstResourceMemMip",
            "PlatformData", "Texture2D", "bIsStreamable", "ResourceMem"):
    hits = [s for s in segs if key in s[2]]
    print(f"\n== {key}: {len(hits)} 段")
    for h in hits[:6]:
        print(f"   pa={h[0]:#x} n={h[1]} {h[2][:8]}")
