# -*- coding: utf-8 -*-
"""v14 -> v15: MeshUVChannelInfo.LocalUVDensities ad=3 (占槽 2/3/4), pc=6"""
import usmaplib

W = r"C:\Users\20751\Desktop\绝区0\异环UE5\work"
m = usmaplib.load(W + r"\v14.usmap")
for s in m["structs"]:
    if s[0] == "MeshUVChannelInfo":
        print("before:", [(p[0], p[1], p[2], p[3]) for p in s[4]])
        s[2] = 6  # 属性槽总数
        for p in s[4]:
            if p[2] == "LocalUVDensities":
                p[1] = 3  # arrayDim -> slots 2,3,4
        print("after :", [(p[0], p[1], p[2], p[3]) for p in s[4]])
usmaplib.save(m, W + r"\v15.usmap")
print("saved v15")
