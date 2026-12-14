# -*- coding: utf-8 -*-
"""逐级 oracle：截断 SkeletalMesh 属性表，让下一个非零索引报错，
   从而得到每个属性读完后在流中的绝对位置。"""
import subprocess
import re
import sys
import usmaplib

IO = r"C:/Users/20751/Desktop/异环/ue/io"
TARGET = "player_076_shinku_skin.uasset"
TOOL = r"C:/Users/20751/Desktop/异环/uetool"

base = usmaplib.load(r"D:\ue_work\v7.usmap")
sm = next(s for s in base["structs"] if s[0] == "SkeletalMesh")
full = list(sm[4])

ks = [int(x) for x in sys.argv[1:]] or [6, 8, 12, 15, 22, 26, 27]
for k in ks:
    m = usmaplib.load(r"D:\ue_work\v7.usmap")
    s = next(x for x in m["structs"] if x[0] == "SkeletalMesh")
    s[4] = [p for p in full if p[0] <= k]
    s[2] = len(s[4])
    s[3] = len(s[4])
    path = rf"D:\ue_work\pk{k}.usmap"
    usmaplib.save(m, path)
    r = subprocess.run(["dotnet", "run", "--no-build", "--", "--probe", IO, path, TARGET, "1"],
                       cwd=TOOL, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = r.stdout + r.stderr
    i = out.find("Could not read SkeletalMesh")
    seg = out[i:] if i >= 0 else ""
    mm = re.search(r"Unknown property with value (\d+)", seg)
    pm = re.search(r"Pos:(\d+)", seg)
    names = {p[0]: p[2] for p in full}
    print(f"k={k:2d}  next={mm.group(1) if mm else '?':>4}  pos={pm.group(1) if pm else '?':>9}"
          f"  lastprop={names.get(k, '-')}")
