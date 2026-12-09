import collections, statistics as st, sys
load=collections.defaultdict(list); req=collections.defaultdict(list)
for line in open(sys.argv[1]):
    if line.startswith('#'): continue
    f=line.rstrip('\n').split('\t')
    if f[0]=='load': load[(f[1],f[2])].append((int(f[4]),float(f[5]),f[6] if len(f)>6 else ''))
    else: req[(f[1],f[2],f[3],int(f[4]))].append(int(f[6]))
n=max(k[3] for k in req)
bi=st.median(x[0] for x in load[('none','0')])
print("COLD LOAD PL1: instructions minus empty-process baseline (median); in-process split from the median run")
base=None
for k in sorted(load, key=lambda k:(k[0]!='builtin',k[0]!='regex',int(k[1]))):
    if k[0]=='none': continue
    rows=sorted(load[k]); i=rows[len(rows)//2][0]-bi
    base=base or i
    print(f"  {k[0]:8s} budget {int(k[1])>>10:5d} KiB  {i/1e6:8.1f} M instr  x{i/base:.3f}  | {rows[len(rows)//2][2]}")
print(f"PER REQUEST: (n={n} minus n=0)/{n}, instructions, median of reps")
for pl in sorted({k[0] for k in req}):
  for sc in ['benign','prose','attack']:
    vals={}
    for cfg in ['builtin','regex','dfa','ceiling']:
        vals[cfg]=(st.median(req[(pl,sc,cfg,n)])-st.median(req[(pl,sc,cfg,0)]))/n
    print(f"  PL{pl} {sc:7s} built-in {vals['builtin']/1e6:7.3f} M | wrapper+regex {vals['regex']/1e6:7.3f} M | wrapper+DFA {vals['dfa']/1e6:7.3f} M ({(vals['dfa']/vals['regex']-1)*100:+.1f}% vs wrapper+regex) | ceiling {vals['ceiling']/1e6:7.3f} M ({(vals['ceiling']/vals['regex']-1)*100:+.1f}%)")
