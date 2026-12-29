"""Find duplicate normalized lines without emitting the source."""
from collections import defaultdict
from pathlib import Path
import json,hashlib
from .guard import check

def repeated(root):
    files={}
    gate=check(root,inventory=files)
    partial=any(x['code']=='inventory' for x in gate['issues'])
    groups=defaultdict(list)
    count=0
    for name,(_,size) in sorted(files.items()):
        if Path(name).suffix not in ('.py','.php','.js','.jsx','.ts','.tsx','.vue','.css','.go','.java','.cs'):
            continue
        path=Path(root)/name
        if size>1_000_000 or path.is_symlink():
            partial=True
            continue
        try:
            lines=[(i,x.strip()) for i,x in enumerate(path.read_text(encoding='utf-8-sig').splitlines(),1) if x.strip()]
        except (OSError,UnicodeError):
            partial=True
            continue
        count+=1
        for start in range(len(lines)-7):
            block='\n'.join(x for _,x in lines[start:start+8])
            if len(block)<120:
                continue
            if len(groups)>=120000:
                partial=True
                break
            key=hashlib.sha256(block.encode()).digest()
            items=groups[key]
            if len(items)<12 and (not items or items[-1][0]!=name or lines[start][0]>=items[-1][1]+8):
                items.append([name,lines[start][0]])
    seen={}
    matches=[]
    for items in groups.values():
        if len(items)<2 or any(i<seen.get(n,0) for n,i in items):
            continue
        matches.append(items)
        for n,i in items:
            seen[n]=i+8
        if len(matches)==100:
            partial=True
            break
    return dict(status='INCOMPLETE' if partial or not count else 'REVIEW',files=count,groups=matches,snapshot=gate['snapshot'])

def main(argv):
    import argparse
    p=argparse.ArgumentParser(prog='verity repeats')
    p.add_argument('project')
    try:
        r=repeated(p.parse_args(argv).project)
        print(json.dumps(r,indent=2,ensure_ascii=False))
        return 2 if r['status']=='INCOMPLETE' else 0
    except (ValueError,OSError,RuntimeError):
        print('{"status":"INPUT_ERROR"}')
        return 3
