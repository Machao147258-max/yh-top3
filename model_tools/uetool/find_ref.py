"""精确反查：谁引用了属性数组起点 0xc16ada8 / FuncInfo 起点 0xc16ac88"""
import numpy as np
from elfbase import Elf

e = Elf()
drva, arr = e.qwords(".data.rel.ro")

for target, name in [(0xc16ada8, "属性数组起点"), (0xc16ac88, "FuncInfo起点"),
                     (0xc16a088, "NewMesh记录")]:
    idx = np.nonzero(arr == target)[0]
    print(f"\n=== {name} {target:#x} 被引用 {len(idx)} 次 ===")
    for k in idx[:6]:
        pos = drva + int(k) * 8
        print(f"\n-- ref @ {pos:#x}")
        for j in range(-8, 10):
            va = pos + j * 8
            v = e.q(va)
            if v is None: continue
            sec = e.sec_of(v) if v else None
            s = e.cstr(v, 64) if sec == ".rodata" else None
            mark = "  <<<" if j == 0 else ""
            print(f"   {va:#x} [{j:+3d}] = {v:#018x} {str(sec):14s} {repr(s) if s else ''}{mark}")
