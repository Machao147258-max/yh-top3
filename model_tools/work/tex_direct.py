# -*- coding: utf-8 -*-
"""按“索引 -> usmap 类型”直接构造 Texture2D 属性表并 probe。

用法: py tex_direct.py <out.usmap> "<i:type,...>"
type 语法: b=Byte i=Int i64=Int64 f=Float d=Double
           bool=Bool u16=UInt16 u32=UInt32 u8=Int8
           st:Name=Struct  en:Name=Enum  a=Array<Byte>
"""
import sys
import usmaplib

TYPE = {
    "b": ("s", 0), "i": ("s", 2), "i64": ("s", 21), "f": ("s", 3), "d": ("s", 7),
    "bool": ("s", 1), "u16": ("s", 20), "u32": ("s", 19), "u64": ("s", 18),
    "u8": ("s", 23), "i8": ("s", 23), "i16": ("s", 22), "name": ("s", 5),
    "str": ("s", 10), "text": ("s", 11), "obj": ("s", 4), "a": ("arr", ("s", 0)),
}


def parse(spec):
    out = {}
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        k, v = part.split(":", 1)
        idx = int(k)
        v = v.strip()
        if v.startswith("st:"):
            out[idx] = ("struct", v[3:])
        elif v.startswith("en:"):
            out[idx] = ("enum", ("s", 0), v[3:])
        else:
            out[idx] = TYPE[v]
    return out


if __name__ == "__main__":
    dst = sys.argv[1]
    spec = sys.argv[2]
    total = int(sys.argv[3]) if len(sys.argv) > 3 else 17
    m = parse(spec)
    ents = []
    for i in range(total):
        tr = m.get(i, ("s", 0))
        ents.append([i, 1, f"P{i}", tr])
    print(f"total={total} 非零={sorted(m)}")
    for e in ents:
        if e[0] in m:
            print(f"  [{e[0]:2d}] {e[3]}")
    u = usmaplib.load(r"D:\ue_work\v9.usmap")
    for s in u["structs"]:
        if s[0] == "Texture2D":
            s[2] = len(ents)
            s[3] = len(ents)
            s[4] = ents
    usmaplib.save(u, dst)
    print("saved", dst)
