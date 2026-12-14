import struct, time, numpy as np

SO = r"D:\ue_work\libUnreal.so"
data = open(SO, "rb").read()
print("size", len(data))

# 段: (name, va, off, size)
SECS = [
    (".rodata",       0xaa400,   0xaa400,   0xf2fc3c),
    (".text",         0x24de000, 0x24da000, 0x97fdc10),
    (".data.rel.ro",  0xbce2880, 0xbcda880, 0x24ec248),
    (".data",         0xe1eaf80, 0xe1def80, 0x35500),
]
def off2va(o):
    for n, va, off, sz in SECS:
        if off <= o < off + sz: return va + (o - off)
    return None
def va2off(v):
    for n, va, off, sz in SECS:
        if va <= v < va + sz: return off + (v - va)
    return None

# 1. 找类名字符串
targets = [b"SkeletalMesh\x00", b"MorphTarget\x00", b"SkinnedAsset\x00"]
found = {}
for t in targets:
    hits, i = [], 0
    while True:
        i = data.find(t, i)
        if i < 0: break
        v = off2va(i)
        if v: hits.append((i, v))
        i += 1
    found[t] = hits
    print(f"{t!r}: {len(hits)} hits -> {[hex(v) for _, v in hits[:6]]}")

# 2. 在 .data.rel.ro 里扫指针
drva, droff, drsz = 0xbce2880, 0xbcda880, 0x24ec248
arr = np.frombuffer(data, dtype="<u8", count=drsz // 8, offset=droff)
for t, hits in found.items():
    name = t.rstrip(b"\x00").decode()
    for _, va in hits[:4]:
        idx = np.nonzero(arr == va)[0]
        print(f"[ptr] {name} @ {hex(va)} referenced {len(idx)} times, first: {[hex(drva + int(i)*8) for i in idx[:6]]}")
