"""定位 UE5 FClassParams：用 PackageName="/Script/..." 作锚点。"""
import numpy as np
from elfbase import Elf

e = Elf()
D = e.data

# 1) 找所有 "/Script/" 开头的字符串
print("=== 找 PackageName 字符串 ===")
pkgs = []
rva, roff, rsz = e.rod
blob = D[roff:roff + rsz]
i = 0
while True:
    i = blob.find(b"/Script/", i)
    if i < 0: break
    # 必须位于字符串起点（前一字节为 \0）
    if i == 0 or blob[i-1] == 0:
        s = blob[i:i+120].split(b"\x00")[0]
        try:
            pkgs.append((rva + i, s.decode()))
        except UnicodeDecodeError:
            pass
    i += 1
print(f"PackageName 候选 {len(pkgs)} 个，前 8：")
for va, s in pkgs[:8]:
    print(f"  {va:#x} {s}")

# 2) 在 .data.rel.ro 找引用
drva, arr = e.qwords(".data.rel.ro")
print(f"\n.data.rel.ro qwords={len(arr):,}")

pkgset = {}
for va, s in pkgs:
    pkgset.setdefault(va, s)

# 建索引：值 -> 位置
vals = np.array(list(pkgset.keys()), dtype="<u8")
print(f"唯一 PackageName {len(vals)}")

# 对每个 PackageName 找引用
hits = []
for pv in vals:
    idx = np.nonzero(arr == pv)[0]
    for k in idx:
        hits.append((drva + int(k) * 8, pv, pkgset[pv]))
print(f"引用总数 {len(hits)}")

# 3) 检查每个引用点：前一个 qword 应是 ClassName（合法标识符），前两个应是 code ptr
print("\n=== 检查引用点结构 ===")
good = 0
for pos, pv, pname in hits[:12]:
    print(f"\n-- pos={pos:#x} pkg={pname}")
    for k in range(-4, 6):
        v = e.q(pos + k * 8)
        sec = e.sec_of(v) if v else None
        s = None
        if sec == ".rodata":
            s = e.cstr(v, 120)
        print(f"   {pos+k*8:#x} [{k:+2d}] = {v:#018x} {str(sec):14s} {repr(s) if s else ''}")

# 4) 统计：ClassName 在 -1 位置且合法 的比例
print("\n=== 判定 ClassName 偏移 ===")
for off in (-1, -2, -3):
    ok = 0
    for pos, pv, pname in hits:
        v = e.q(pos + off * 8)
        if v and e.sec_of(v) == ".rodata" and e.is_ident(v):
            ok += 1
    print(f"  ClassName 在 {off}*8: {ok}/{len(hits)} = {ok/max(1,len(hits))*100:.1f}%")
