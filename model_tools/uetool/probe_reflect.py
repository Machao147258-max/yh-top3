import sys, struct, time
import lief

SO = r"D://ue_work//libUnreal.so"
t0 = time.time()
b = lief.ELF.parse(SO)
print("parsed", time.time()-t0, "imagebase=", hex(b.imagebase))
secs = [(s.name, s.virtual_address, s.offset, s.size) for s in b.sections]
print("sections:", len(secs))
interesting = [s for s in secs if s[0] in (".rodata", ".data.rel.ro", ".data", ".text", ".rela.dyn")]
for n, va, off, sz in interesting:
    print(f"  {n:14s} va={va:#x} off={off:#x} size={sz:#x}")
print("relocations dyn:", len(b.relocations_dyn))
print("dynamic entries:", len(b.dynamic_entries))

# 找 "SkeletalMesh\0" 字符串
needle = b"SkeletalMesh\x00"
data = bytearray(open(SO, "rb").read())
idx = data.find(needle)
print("first 'SkeletalMesh' at file offset", hex(idx) if idx >= 0 else None)
hits = []
i = 0
while len(hits) < 12:
    i = data.find(needle, i)
    if i < 0: break
    hits.append(i); i += 1
print("count:", len(hits))

# 文件偏移 -> 虚拟地址
def off2va(o):
    for n, va, off, sz in secs:
        if off <= o < off + sz and sz > 0:
            return va + (o - off)
    return None
vas = [off2va(h) for h in hits]
print("vas:", [hex(v) for v in vas if v])
