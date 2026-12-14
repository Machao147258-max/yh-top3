import struct,sys
d=open('C:/Users/20751/Desktop/绝区0/异环UE5/work/nte3.usmap','rb').read()
p=0
def U(fmt):
    global p
    v=struct.unpack_from(fmt,d,p); p+=struct.calcsize(fmt); return v
magic,=U('<H');ver=d[p];p+=1;cm=d[p];p+=1
cs,ds=U('<II');nc,=U('<I')
names=[]
for i in range(nc):
    l=d[p];p+=1;names.append(d[p:p+l].decode('utf-8'));p+=l
ec,=U('<I');sc,=U('<I')
def parse():
    global p
    tt=d[p];p+=1
    if tt==8: return ('arr',parse())
    if tt==24: return ('map',parse(),parse())
    if tt==25: return ('set',parse())
    if tt==28: return ('opt',parse())
    if tt==9:
        sn,=U('<I');return ('struct',names[sn])
    if tt==26:
        a=parse();en,=U('<I');return ('enum',a,names[en])
    return (tt,)
out={}
for i in range(sc):
    nm,sup=U('<II');pc,spc=U('<HH')
    props=[]
    for j in range(spc):
        idx,=U('<H');ad=d[p];p+=1
        pn,=U('<I');t=d[p];p+=1
        if t==9: sn,=U('<I');ex=('struct',names[sn])
        elif t in (8,25,28): ex=parse()
        elif t==24: ex=parse();parse()
        elif t==26: ex=parse();en,=U('<I');ex=(ex,names[en])
        else: ex=None
        props.append((idx,ad,names[pn],t,ex))
    out[names[nm]]=(names[sup] if sup else None,pc,spc,props)
print('parsed p',p,'/',len(d),' structs',len(out))
for target in sys.argv[1:]:
    if target in out:
        sup,pc,spc,props=out[target]
        print(f'\n### {target}  super={sup}  props={pc} ser={spc}')
        for idx,ad,nm,t,ex in props:
            print(f'  [{idx:3d}] {nm:44s} t={t} {ex if ex else ""}')
    else:
        print(f'\n### {target}  NOT FOUND')
