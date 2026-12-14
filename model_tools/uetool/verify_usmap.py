"""按 CUE4Parse 的逻辑严格解析自己生成的 usmap，定位第一个错位的 struct"""
import struct

data = open(r"D:\ue_work\nte.usmap", "rb").read()
pos = 0
def r(fmt):
    global pos
    n = struct.calcsize(fmt)
    v = struct.unpack_from(fmt, data, pos)[0]
    pos += n
    return v

magic = r("<H")
ver = r("<I")
hasv = r("<B")
comp = r("<B")
cs = r("<I")
ds = r("<I")
print(f"magic={magic:#x} ver={ver} hasv={hasv} comp={comp} cs={cs} ds={ds} pos={pos}")

body_start = pos
nameSize = r("<I")
names = [None]
for i in range(nameSize):
    ln = r("<I")
    s = data[pos:pos+ln].decode("utf-8", "replace")
    pos += ln
    names.append(s)
print(f"nameSize={nameSize} names_read={len(names)-1} pos={pos}")

enumCount = r("<I")
print(f"enumCount={enumCount}")
structCount = r("<I")
print(f"structCount={structCount}")

def read_name():
    i = r("<I")
    if i >= len(names):
        raise ValueError(f"name index {i} >= {len(names)}")
    return names[i]

def parse_type(depth=0):
    t = r("<B")
    if t == 24:
        parse_type(depth+1); read_name()
    elif t == 9:
        read_name()
    elif t in (8, 23, 26):
        parse_type(depth+1)
    elif t == 22:
        parse_type(depth+1); parse_type(depth+1)
    return t

bad = []
for si in range(structCount):
    start = pos
    try:
        nm = read_name()
        sup = read_name()
        pc = r("<H")
        sc = r("<H")
        if sc > 2000:
            bad.append((si, nm, "propCount异常", pc, sc, start))
            break
        for pi in range(sc):
            idx = r("<H")
            ad = r("<B")
            pn = read_name()
            parse_type()
    except Exception as ex:
        bad.append((si, None, str(ex), None, None, start))
        break

print(f"\n解析到第 {si} 个 struct，pos={pos}，总长={len(data)}")
if bad:
    print("异常:", bad[0])
    si0 = bad[0][0]
    # 打印附近几个 struct 名
    print("附近 struct:")
else:
    print("全部解析通过")
