import sys, usmaplib
target=sys.argv[1]; pad=int(sys.argv[2]) if len(sys.argv)>2 else 4
m=usmaplib.load('C:/Users/20751/Desktop/绝区0/异环UE5/work/nte4.usmap')
for s in m['structs']:
    if s[0]==target:
        n=len(s[4])
        s[4].append([n,1,'_pad_'+target,('s',2) if pad==4 else ('s',0)])
        s[2]=s[3]=len(s[4])
        break
else:
    print('not found',target); sys.exit(1)
usmaplib.save(m,'C:/Users/20751/Desktop/绝区0/异环UE5/work/nte4pad.usmap')
print('padded',target,'+',pad)
