"""从已知属性数组 0xc16ada8 反向找宿主 FClassParams。"""
import numpy as np
from elfbase import Elf

e = Elf()
D = e.data

ARR = 0xc16ada8  # USkinnedMeshComponent 属性记录数组中的一条（"SkeletalMesh"）

print("=== 属性数组往前 dump 0x120 ===")
for k in range(-0x120, 0x20, 8):
    va = ARR + k
    v = e.q(va)
    sec = e.sec_of(v) if v else None
    s = e.cstr(v, 60) if sec == ".rodata" else None
    print(f"  {va:#x} [{k:+#5x}] = {v:#018x} {str(sec):14s} {repr(s) if s else ''}")

print("\n=== 找 .data.rel.ro 中引用该区域(0xc16a000..0xc16b000)的 qword ===")
drva, arr = e.qwords(".data.rel.ro")
lo, hi = 0xc16a000, 0xc16b000
mask = (arr >= lo) & (arr < hi)
idx = np.nonzero(mask)[0]
print(f"命中 {len(idx)} 处")
for k in idx[:20]:
    pos = drva + int(k) * 8
    print(f"\n-- ref at {pos:#x} -> {int(arr[k]):#x}")
    for j in range(-6, 8):
        va = pos + j * 8
        v = e.q(va)
        sec = e.sec_of(v) if v else None
        s = e.cstr(v, 60) if sec == ".rodata" else None
        mark = "  <<<" if j == 0 else ""
        print(f"   {va:#x} [{j:+3d}] = {v:#018x} {str(sec):14s} {repr(s) if s else ''}{mark}")
