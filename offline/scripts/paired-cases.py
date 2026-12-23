#!/usr/bin/env python3
"""Build a parity job from local exports and prior trusted comparison reports.
No network or subprocess activity. Manifest paths resolve relative to its folder.
"""
import json,sys,os
from pathlib import Path
def unique(items):
 out={}
 for key,value in items:
  if key in out:raise ValueError('Duplicate JSON key')
  out[key]=value
 return out
def read(p):
 if not p.is_file() or p.stat().st_size>33554432:raise ValueError('Expected a regular input file up to 32 MiB')
 return p.read_bytes().decode('utf-8')
def build(path):
 entries=json.loads(read(path),object_pairs_hook=unique)
 if not isinstance(entries,list) or not 1<=len(entries)<=200:raise ValueError('Expected an array of 1 to 200 cases')
 cases=[];size=0
 for item in entries:
  report=json.loads(read(path.parent/item['report']),object_pairs_hook=unique)
  if report.get('mode')!='trusted-comparison' or report['observation']['source']!='device':raise ValueError('Expected a trusted comparison')
  c=dict(id=item['id'],base=read(path.parent/item['base']),change=read(path.parent/item['change']),target=item['target'],observation=report['observation'],alignment_confirmed=item.get('alignment_confirmed') is True)
  c['mode']=report['observation'].get('mode','merge')
  if 'network' in item:c['network']=read(path.parent/item['network'])
  size+=len(json.dumps(c).encode())
  if size>33554000:raise ValueError('Split into smaller batches')
  cases.append(c)
 return cases
if __name__=='__main__':
 if len(sys.argv) not in (3,4) or len(sys.argv)==4 and sys.argv[3]!='--browser':
  sys.exit('Usage: paired-cases.py MANIFEST.json NEW.json [--browser]')
 try:
  cases=build(Path(sys.argv[1]));os.umask(0o077)
  text=json.dumps(cases if len(sys.argv)==4 else dict(operation='parity',cases=cases),separators=(',',':'))
  with open(sys.argv[2],'x',encoding='utf-8') as dest:dest.write(text)
 except (ValueError,KeyError,TypeError,OSError,AttributeError) as e:sys.exit('Unable to build complete case set. Check files, schema, size and new output path. '+type(e).__name__)
