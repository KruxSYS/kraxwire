"""Check every features.md row: status category, evidence paths, test names, TESTING steps."""
import glob, os, re
pipe, src = '.pipeline', 'src'
feat = open(f'{pipe}/features.md', encoding='utf-8').read()
testing = open(f'{src}/scripts/dist/TESTING.md', encoding='utf-8').read()
steps = set(re.findall(r'^## (\d+)\.', testing, re.M))
code = ''
for f in glob.glob(f'{src}/crates/**/*.rs', recursive=True):
    code += open(f, encoding='utf-8').read()
fns = set(re.findall(r'fn ([a-z0-9_]+)\s*\(', code))
rows = [l for l in feat.splitlines() if re.match(r'^\| [A-Z][A-Za-z]*\d+[a-z]? \|', l)]
cat = {}; bad = []; n_path = n_test = n_ident = n_step = 0; examples = []
for l in rows:
    cells = re.split(r'(?<!\\)\|', l)
    if len(cells) != 6:
        bad.append((cells[1].strip(), 'column count', len(cells)))
    rid, st = cells[1].strip(), cells[4].strip()
    c = ('Verified' if st.startswith('**Verified**') else 'Pending' if st.startswith('**Implemented, Windows check pending**')
         else 'Out of scope' if st.startswith('**Out of scope') else 'OTHER')
    cat[c] = cat.get(c, 0) + 1
    if c == 'OTHER':
        bad.append((rid, 'status', st[:50]))
    ev = []
    for t in re.findall(r'`([^`]+)`', st):
        t = t.strip()
        if re.match(r'^(screenshots|evidence|m9|m10|m11|compare)/', t):
            for one in re.split(r',\s*', t):
                p = one if one.startswith(('screenshots', 'evidence')) else 'screenshots/' + one
                n_path += 1
                (ev.append(p) if glob.glob(f'{pipe}/{p}') else bad.append((rid, 'missing file', p)))
        elif t.startswith('scripts/'):
            n_path += 1
            (ev.append(t) if os.path.exists(f'{src}/{t}') else bad.append((rid, 'missing file', t)))
        elif re.match(r'^[a-z][a-z0-9_]+$', t) and '_' in t:
            if t in fns:
                n_test += 1; ev.append(t)
            elif t in code:
                n_ident += 1; ev.append(t)
            else:
                bad.append((rid, 'unknown identifier', t))
    for sref in re.findall(r'TESTING\.md` step ([\d./]+)', st):
        for n in sref.split('/'):
            n_step += 1
            if n.split('.')[0] not in steps:
                bad.append((rid, 'missing TESTING step', n))
    if c == 'Verified' and not ev and 'VM' not in st:
        bad.append((rid, 'Verified without evidence', ''))
    if c == 'Pending' and 'TESTING.md` step' not in st:
        bad.append((rid, 'pending without TESTING step', ''))
    if c == 'Out of scope' and len(st) < 40:
        bad.append((rid, 'out of scope reason too short', st))
    if c == 'Verified' and ev:
        examples.append((rid, ev[:2]))
print('rows', len(rows), cat)
print(f'evidence files checked {n_path}, test fns checked {n_test}, code identifiers {n_ident}, TESTING step refs {n_step}')
print('problems', len(bad)); [print('  ', b) for b in bad]
print('spot-check (Verified rows, evidence found):')
for rid, ev in examples[:20]:
    print(f'  {rid:4s} {ev}')
