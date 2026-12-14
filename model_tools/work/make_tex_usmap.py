# -*- coding: utf-8 -*-
"""给 Texture2D 生成主定义 + _V1 变体，覆盖不同 cook 批次的 schema。

实测（C:/Users/20751/Desktop/异环/ue/io 实际 pak）：
  17 槽样本 T_player_076_shinku_face_d：
     header@744, P4 Int@750, P5 Int@754, P9 Guid@758(16B), P16 @774(2B) -> 776
     hasGuid@776=0, StripFlags@780 =(G=5,C=0), StripFlags@782, bCooked@784=1
  21 槽样本 T_player_003_sagiri_01_id：
     header@768, P4 Int@776, P5 Int@780, P9 Guid@784(16B), P16 @800(2B), P20 @802(1B) -> 803
     hasGuid@803=0, StripFlags@807 =(G=5,C=0), StripFlags@809, bCooked@811=1

=> idx16 = UInt16(2B) 两套一致；idx20 = Byte(1B)。单一主定义即可覆盖。
V1 变体保留 idx16=Byte(1B) 用于「少 1 字节」的第三类样本。
"""
import sys
import usmaplib

TOTAL = 40
MAIN = {4: ("s", 2), 5: ("s", 2), 9: ("struct", "Guid"),
        16: ("s", 20), 20: ("s", 0), 32: ("s", 0)}
V1 = {4: ("s", 2), 5: ("s", 2), 9: ("struct", "Guid"),
      16: ("s", 0), 20: ("s", 0), 32: ("s", 0)}


def ents(m):
    return [[i, 1, f"P{i}", m.get(i, ("s", 0))] for i in range(TOTAL)]


if __name__ == "__main__":
    dst = sys.argv[1]
    m = usmaplib.load(r"D:\ue_work\v9.usmap")
    t2d, v1 = ents(MAIN), ents(V1)
    found = False
    for s in m["structs"]:
        if s[0] == "Texture2D":
            s[2] = len(t2d); s[3] = len(t2d); s[4] = t2d
            found = True
    if not found:
        raise SystemExit("Texture2D not found in v9")
    m["structs"] = [s for s in m["structs"] if s[0] != "Texture2D_V1"]
    m["structs"].append(["Texture2D_V1", None, len(v1), len(v1), v1])
    n = usmaplib.save(m, dst)
    print(f"written {dst} {n:,} B  structs={len(m['structs'])}")
    print("  主定义 idx16=UInt16(2B) idx20=Byte(1B) / 变体 idx16=Byte(1B)")
