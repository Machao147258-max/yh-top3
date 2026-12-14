"""ELF 基础工具：节表、VA<->offset、字符串读取。供 usmap 生成器复用。"""
import struct, numpy as np, sys

SO = r"D:\ue_work\libUnreal.so"

class Elf:
    def __init__(self, path=SO):
        self.data = open(path, "rb").read()
        self.secs = self._parse_sections()
        self._by_name = {n: (va, off, sz) for n, va, off, sz in self.secs}
        # .rodata 范围，用于快速判断"是否字符串指针"
        self.rod = self._by_name.get(".rodata")
        self.drr = self._by_name.get(".data.rel.ro")
        self.text = self._by_name.get(".text")

    def _parse_sections(self):
        d = self.data
        assert d[:4] == b"\x7fELF"
        is64 = d[4] == 2
        assert is64, "need ELF64"
        e_shoff = struct.unpack_from("<Q", d, 0x28)[0]
        e_shentsize = struct.unpack_from("<H", d, 0x3A)[0]
        e_shnum = struct.unpack_from("<H", d, 0x3C)[0]
        e_shstrndx = struct.unpack_from("<H", d, 0x3E)[0]
        # 先拿 shstrtab
        off = e_shoff + e_shstrndx * e_shentsize
        shstr_off = struct.unpack_from("<Q", d, off + 0x18)[0]
        shstr_sz = struct.unpack_from("<Q", d, off + 0x20)[0]
        strtab = d[shstr_off:shstr_off + shstr_sz]
        out = []
        for i in range(e_shnum):
            b = e_shoff + i * e_shentsize
            name_off = struct.unpack_from("<I", d, b)[0]
            flags = struct.unpack_from("<Q", d, b + 0x08)[0]
            addr = struct.unpack_from("<Q", d, b + 0x10)[0]
            foff = struct.unpack_from("<Q", d, b + 0x18)[0]
            size = struct.unpack_from("<Q", d, b + 0x20)[0]
            if size == 0:
                continue
            nm = strtab[name_off:].split(b"\x00")[0].decode("latin1")
            out.append((nm, addr, foff, size))
        return out

    def va2off(self, va):
        for n, sva, soff, sz in self.secs:
            if sva <= va < sva + sz:
                return soff + (va - sva)
        return None

    def off2va(self, off):
        for n, sva, soff, sz in self.secs:
            if soff <= off < soff + sz:
                return sva + (off - soff)
        return None

    def sec_of(self, va):
        for n, sva, soff, sz in self.secs:
            if sva <= va < sva + sz:
                return n
        return None

    def cstr(self, va, maxn=256):
        o = self.va2off(va)
        if o is None:
            return None
        raw = self.data[o:o + maxn].split(b"\x00")[0]
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def is_ident(self, va, maxn=128):
        """是否指向一个合法 C++ 标识符/限定名（可含 _ : < > . / 空格）"""
        s = self.cstr(va, maxn)
        if not s or len(s) < 2 or len(s) > 200:
            return None
        ok = all(c.isalnum() or c in "_:<>,. /[]*&" for c in s)
        return s if ok else None

    def q(self, va):
        o = self.va2off(va)
        if o is None or o + 8 > len(self.data):
            return None
        return struct.unpack_from("<Q", self.data, o)[0]

    def u32(self, va):
        o = self.va2off(va)
        if o is None or o + 4 > len(self.data):
            return None
        return struct.unpack_from("<I", self.data, o)[0]

    def find_all(self, needle):
        """返回 .rodata 中该字符串的 VA 列表"""
        if not self.rod:
            return []
        rva, roff, rsz = self.rod
        blob = self.data[roff:roff + rsz]
        out, i = [], 0
        while True:
            i = blob.find(needle, i)
            if i < 0:
                break
            out.append(rva + i)
            i += 1
        return out

    def qwords(self, secname):
        """返回某节的 (起始VA, numpy u64 数组)"""
        va, off, sz = self._by_name[secname]
        arr = np.frombuffer(self.data, dtype="<u8", count=sz // 8, offset=off)
        return va, arr


if __name__ == "__main__":
    e = Elf()
    for n, va, off, sz in e.secs:
        if n.startswith("."):
            print(f"{n:20s} va={va:#012x} off={off:#012x} sz={sz:#012x} ({sz:,})")
