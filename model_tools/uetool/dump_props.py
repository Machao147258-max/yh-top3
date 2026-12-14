"""提取单个类的完整属性表，用于确认字段语义"""
import sys
sys.path.insert(0, r"C:\Users\20751\Desktop\异环\uetool")
from elfbase import Elf

e = Elf()
FCP = 0xc16be68

pa = e.q(FCP + 0x28)
print(f"PropertyArray = {pa:#x}")

def u32(va):
    return e.u32(va)

i = 0
print(f"\n{'idx':>3} {'name':32s} {'+08':>10} {'flags?':>8} {'dim?':>6} {'lo18':>8} {'hi18':>8} {'+30':>12} {'+38':>12}")
while True:
    ptr = e.q(pa + i * 8)
    if not ptr or ptr == 0:
        break
    name = e.cstr(e.q(ptr), 48) if e.q(ptr) else None
    f8 = e.q(ptr + 8)
    w10 = u32(ptr + 0x10) or 0
    w14 = u32(ptr + 0x14) or 0
    w18 = u32(ptr + 0x18) or 0
    w1c = u32(ptr + 0x1c) or 0
    w30 = e.q(ptr + 0x30) or 0
    w38 = e.q(ptr + 0x38) or 0
    print(f"{i:>3} {str(name):32s} {f8:>10x} {w10:>8x} {w14:>6x} {w18:>8x} {w1c:>8x} {w30:>12x} {w38:>12x}")
    i += 1
    if i > 200:
        break
print(f"\n总属性数 {i}")
