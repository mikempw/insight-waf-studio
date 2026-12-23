# Read-only count of static TMUI declarations. Emit aggregate counts only.
cd /usr/local/www/tmui || exit 1
python - <<'PY'
from __future__ import print_function
import collections, os, re
for folder,ext in [('tmui','.html'),('WEB-INF/xml','.xml')]:
    counts=collections.Counter()
    sizes=collections.Counter()
    for root,dirs,files in os.walk(folder):
        for f in files:
            if not f.endswith(ext): continue
            counts['files']+=1
            with open(os.path.join(root,f)) as stream:
                text=re.sub(r'<!--.*?-->|<script\b[^>]*>.*?</script>', '',stream.read(),flags=re.S|re.I)
            if ext=='.xml':
                counts['forms']+=len(re.findall(r'<screen:form\b',text))
                counts['show_hide']+=len(re.findall(r'<member:(?:show|hide)\b',text))
                continue
            fields=[]
            for kind,attrs in re.findall(r'<(input|textarea|select)(?=[\s/>])([^>]*)>',text,re.I):
                kind=kind.lower()
                if kind=='input':
                    m=re.search(r'''(?:^|\s)type\s*=\s*["']?([\w-]+)''',attrs,re.I)
                    kind=m.group(1).lower() if m else 'text'
                if kind in ('submit','button','reset','image','hidden'): continue
                fields.append(kind)
            counts.update(fields)
            if fields: sizes[len(fields)]+=1
    for k,v in sorted(counts.items()): print(folder,k,v)
    for n,v in sorted(sizes.items()): print('size',n,v)
PY
