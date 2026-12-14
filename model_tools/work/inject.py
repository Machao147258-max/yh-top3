import sys, json, usmaplib

# 手工 struct 定义: name -> [(propName, typeTree)]
# typeTree: ('s',code) ('struct',name) ('arr',inner) ('set',inner) ('map',k,v) ('enum',inner,name) ('opt',inner)
EXTRA = json.load(open(sys.argv[1], encoding='utf-8')) if len(sys.argv) > 1 else {}

m = usmaplib.load('C:/Users/20751/Desktop/绝区0/异环UE5/work/nte3.usmap')
have = {s[0] for s in m['structs']}
added = 0
for name, spec in EXTRA.items():
    if name in have:
        continue
    props = []
    for i, (pn, tree) in enumerate(spec['props']):
        if isinstance(tree, list):
            tree = tuple(tree) if len(tree) == 2 else (tree[0], tuple(tree[1]) if isinstance(tree[1], list) else tree[1])
        props.append([i, 1, pn, tree])
    m['structs'].append([name, spec.get('super'), len(props), len(props), props])
    added += 1
print('added', added, 'total', len(m['structs']))
n = usmaplib.save(m, 'C:/Users/20751/Desktop/绝区0/异环UE5/work/nte3.usmap')
print('saved', n)
