import struct, numpy as np

SO = r"D:\ue_work\libUnreal.so"
data = open(SO, "rb").read()
SECS = [
    (".rodata",       0xaa400,   0xaa400,   0xf2fc3c),
    (".text",         0x24de000, 0x24da000, 0x97fdc10),
    (".data.rel.ro",  0xbce2880, 0xbcda880, 0x24ec248),
    (".data",         0xe1eaf80, 0xe1def80, 0x35500),
]
def va2off(v):
    for n, va, off, sz in SECS:
        if va <= v < va + sz: return off + (v - va)
    return None
def q(v):
    o = va2off(v)
    return struct.unpack_from("<Q", data, o)[0] if o is not None and o + 8 <= len(data) else None
def ascii_at(v, n=64):
    o = va2off(v)
    if o is None: return None
    s = data[o:o+n].split(b"\x00")[0]
    try: return s.decode("ascii")
    except: return None
def where(v):
    for n, va, off, sz in SECS:
        if va <= v < va + sz: return n
    return "?"

# 对 SkeletalMesh 全部副本扫引用
hits, i = [], 0
while True:
    i = data.find(b"SkeletalMesh\x00", i)
    if i < 0: break
    hits.append(0xaa400 + i - 0xaa400); i += 1
drva, droff, drsz = 0xbce2880, 0xbcda880, 0x24ec248
arr = np.frombuffer(data, dtype="<u8", count=drsz // 8, offset=droff)
total = 0
for va in hits:
    idx = np.nonzero(arr == va)[0]
    if len(idx):
        total += len(idx)
        print(f"SkeletalMesh @{hex(va)} refs={len(idx)} -> {[hex(drva+int(x)*8) for x in idx[:5]]}")
print("total refs for SkeletalMesh:", total)

print("\n=== dump around SkinnedAsset ref 0xc16ade8 ===")
base = 0xc16ade8
for k in range(-4, 12):
    v = base + k * 8
    val = q(v)
    if val is None: continue
    tag = where(val)
    s = ascii_at(val) if tag == ".rodata" else None
    print(f"  {v:#x} [{k:+3d}] = {val:#018x}  in {tag:12s} {('\"'+s+'\"') if s else ''}")
