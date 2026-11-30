"""BL8 follow-up: on the 16-access multi-area network (gen_a16_planted_s1_areas), DNA's routes differ
from the model's. For every subnet route of the base snapshot where they differ, which side do the
real FRRouting and BIRD routers of the lab agree with (results/lab/.../baseline*/run*/observed.json)?

    python baselines/dna/areas_vs_lab.py      (after `bl-batfish dna`; from any folder)

Writes results/bl8/areas_vs_lab.csv and prints the counts."""
import csv
import glob
import json
import os
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RES = os.path.join(ROOT, 'results')
NET = 'gen_a16_planted_s1_areas'
rows = [r for r in csv.DictReader(open(os.path.join(RES, 'bl8', 'compare.csv')))
        if r['network'] == NET and r['change'] == 'base']
sub = [r for r in rows if r['prefix'].startswith('subnet ')]
print(len(rows), 'base routes where DNA differs from the model;', len(sub), 'of them to subnets (the lab observes subnet routes)')
out, cnt = [], Counter()
for impl in ['baseline', 'baseline__bird']:
    for path in sorted(glob.glob(os.path.join(RES, 'lab', NET, impl, 'run*', 'observed.json'))):
        obs = json.load(open(path))['routes']
        run = os.path.basename(os.path.dirname(path))
        for r in sub:
            s = r['prefix'].split()[1]
            real = ' '.join(sorted(obs.get(r['from'], {}).get(s, []))) or 'none'
            who = 'model' if real == r['ours'] else ('DNA' if real == r['dna'] else 'neither')
            cnt[(impl, who)] += 1
            out.append([impl, run, r['from'], r['prefix'], r['ours'], r['dna'], real, who])
with open(os.path.join(RES, 'bl8', 'areas_vs_lab.csv'), 'w', newline='') as f:
    w = csv.writer(f)
    w.writerow(['lab', 'run', 'from', 'prefix', 'model', 'dna', 'real routers', 'real routers agree with'])
    w.writerows(out)
for k, v in sorted(cnt.items()):
    print(f'{k[0]}: real routers agree with {k[1]} on {v}')
