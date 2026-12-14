import struct

def load(path):
    d = open(path, 'rb').read()
    p = 0
    def U(fmt):
        nonlocal p
        v = struct.unpack_from(fmt, d, p); p += struct.calcsize(fmt); return v
    magic, = U('<H'); ver = d[p]; p += 1; cm = d[p]; p += 1
    cs, ds = U('<II'); nc, = U('<I')
    names = []
    for i in range(nc):
        l = d[p]; p += 1
        names.append(d[p:p + l].decode('utf-8')); p += l
    ec, = U('<I'); sc, = U('<I')

    def parse():
        nonlocal p
        t = d[p]; p += 1
        if t == 8:  return ('arr', parse())
        if t == 24: return ('map', parse(), parse())
        if t == 25: return ('set', parse())
        if t == 28: return ('opt', parse())
        if t == 9:
            n, = U('<I'); return ('struct', names[n])
        if t == 26:
            a = parse(); n, = U('<I'); return ('enum', a, names[n])
        return ('s', t)

    structs = []
    for i in range(sc):
        nm, sup = U('<II'); pc, spc = U('<HH'); props = []
        for j in range(spc):
            idx, = U('<H'); ad = d[p]; p += 1
            pn, = U('<I'); t = d[p]; p += 1
            if t == 9:
                n, = U('<I'); tree = ('struct', names[n])
            elif t in (8, 25, 28):
                inner = parse()
                tree = ('arr' if t == 8 else 'set' if t == 25 else 'opt', inner)
            elif t == 24:
                k = parse(); v = parse(); tree = ('map', k, v)
            elif t == 26:
                a = parse(); n, = U('<I'); tree = ('enum', a, names[n])
            else:
                tree = ('s', t)
            props.append([idx, ad, names[pn], tree])
        structs.append([names[nm], names[sup] if sup else None, pc, spc, props])
    return {'ver': ver, 'cm': cm, 'names': names, 'structs': structs}


def save(m, path):
    names = list(m['names'])
    nidx = {n: i for i, n in enumerate(names)}
    def ni(s):
        if not s: return 0
        if s not in nidx:
            nidx[s] = len(names); names.append(s)
        return nidx[s]

    def wt(tree):
        out = bytearray()
        k = tree[0]
        if k == 's':      out += bytes([tree[1]])
        elif k == 'struct': out += bytes([9]) + struct.pack('<I', ni(tree[1]))
        elif k == 'arr':  out += bytes([8]) + wt(tree[1])
        elif k == 'set':  out += bytes([25]) + wt(tree[1])
        elif k == 'opt':  out += bytes([28]) + wt(tree[1])
        elif k == 'map':  out += bytes([24]) + wt(tree[1]) + wt(tree[2])
        elif k == 'enum': out += bytes([26]) + wt(tree[1]) + struct.pack('<I', ni(tree[2]))
        else: raise ValueError(tree)
        return out

    body = bytearray()
    sbody = bytearray()
    sbody += struct.pack('<I', len(m['structs']))
    for nm, sup, pc, spc, props in m['structs']:
        sbody += struct.pack('<II', ni(nm), ni(sup) if sup else 0)
        sbody += struct.pack('<HH', pc, spc)
        for idx, ad, pn, tree in props:
            sbody += struct.pack('<H', idx) + bytes([ad]) + struct.pack('<I', ni(pn)) + wt(tree)
    body += struct.pack('<I', len(names))
    for n in names:
        b = n.encode('utf-8'); body += bytes([len(b)]) + b
    body += struct.pack('<I', 0)
    body += sbody
    hdr = struct.pack('<H', 0x30C4) + bytes([m['ver'], m['cm']])
    hdr += struct.pack('<II', len(body), len(body))
    open(path, 'wb').write(hdr + bytes(body))
    return len(hdr) + len(body)
