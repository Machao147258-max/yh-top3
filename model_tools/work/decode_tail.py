# -*- coding: utf-8 -*-
"""MI 尾部 slot40/43 解码 + hasGuid 校验"""
import struct

d = open(r"C:\Users\20751\Desktop\绝区0\异环UE5\work\mi.bin", "rb").read()


def frag(u):
    return dict(skip=u & 0x7F, z=(u >> 7) & 1, val=(u >> 8) & 0x7F, last=(u >> 15) & 1)


print(f"total={len(d)}")
print("hex 3590-3700:")
for base in range(3590, 3700, 16):
    print(f"  {base}: {d[base:base+16].hex()}")

p = 3596
cnt, = struct.unpack_from("<i", d, p)
p += 4
print(f"\nslot40: array count={cnt} @ {p}")
for e in range(cnt):
    h, = struct.unpack_from("<H", d, p); p += 2
    f = frag(h)
    mask = d[p]; p += 1
    print(f"  elem[{e}] hdr={f} mask=0x{mask:02x} (bit set=zero)")
    if not f['z']:
        print("    !! 无零掩码, 与预期不符")
    # 3 slots: 0 float, 1 float(zero), 2 name
    v0, = struct.unpack_from("<f", d, p); p += 4
    nm_i, nm_n = struct.unpack_from("<ii", d, p); p += 8
    print(f"    slot0 float={v0}  slot2 name[{nm_i}] num={nm_n}")
print(f"slot40 array end @ {p}")

# slot43
h, = struct.unpack_from("<H", d, p)
f = frag(h)
p += 2
print(f"\nslot43 hdr @ {p-2}: {f}")
if f['val'] > 0:
    if f['z']:
        nbytes = 1 if f['val'] <= 8 else (2 if f['val'] <= 16 else ((f['val'] + 31) // 32) * 4)
        mask = d[p:p + nbytes]; p += nbytes
        print(f"  mask={mask.hex()} (bit set=zero)")
    # 盲打印 32 字节
    print(f"  data: {d[p:p+32].hex()}")
    print(f"  试试 int32: {[struct.unpack_from('<i', d, p+4*i)[0] for i in range(4)]}")
    p += 16  # 假设 16 字节
print(f"slot43 end @ {p}")
tail, = struct.unpack_from("<i", d, p)
print(f"hasGuid @ {p} = {tail}")
p += 4
print(f"object guid @ {p}: {d[p:p+16].hex().upper()}")
p += 16
print(f"end @ {p} (export 应在此结束)")
