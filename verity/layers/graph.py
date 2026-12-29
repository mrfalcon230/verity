"""Local import graph. Never imports the reviewed package."""
import ast
import re
from collections import deque,defaultdict
from pathlib import Path
from .guard import check

EXT={'.py','.js','.jsx','.mjs','.cjs','.ts','.tsx','.php','.css','.vue','.go','.rs'}
def clean(s):
    return re.sub(r'[^\w./@-]','',s)

def graph(project):
    root=Path(project).resolve(strict=True)
    files={}
    result=check(root,inventory=files)
    nodes={}
    skipped=[i['path'] for i in result['issues'] if i['code']=='inventory']
    raw=defaultdict(set)
    modules={}
    for p in files:
        if p.endswith('.py'):
            key=p[:-3].removesuffix('/__init__').replace('/','.')
            modules[key]=p
    for name,(_,size) in sorted(files.items()):
        suffix=Path(name).suffix.lower()
        if suffix not in EXT: continue
        if size>1_000_000 or len(nodes)>=5000:
            skipped.append(name)
            continue
        try:
            content=(root/name).read_text(encoding='utf-8-sig')
            symbols=[]
            if suffix=='.py':
                unit=ast.parse(content)
                base=name.split('/')[:-1]
                for item in ast.walk(unit):
                    if isinstance(item,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                        symbols.append((item.name,item.lineno))
                    if isinstance(item,ast.Import):
                        for alias in item.names:
                            if alias.name in modules: raw[name].add(modules[alias.name])
                    if isinstance(item,ast.ImportFrom):
                        prefix=base[:len(base)-item.level+1] if item.level else []
                        target='.'.join(prefix+([item.module] if item.module else []))
                        for choice in [target]+[target+'.'+a.name for a in item.names]:
                            if choice in modules: raw[name].add(modules[choice])
            else:
                for m in re.finditer(r"(?m)^\s*(?:export\s+)?(?:default\s+)?(?:public\s+)?(?:async\s+)?(?:function|class|interface|const|func|fn|type)\s+([\w$]+)",content):
                    symbols.append((m[1],content.count('\n',0,m.start())+1))
                    if len(symbols)>=100: break
                for dep in re.findall(r"""(?:from\s*|(?:import|require|@import)\s*\(?\s*)["'](\.[^"']+)["']""",content):
                    import posixpath
                    key=posixpath.normpath(posixpath.join(posixpath.dirname(name),dep))
                    for choice in [key]+[key+f+ext for f in ('','/index') for ext in sorted(EXT)]:
                        if choice in files:
                            raw[name].add(choice)
                            break
            nodes[name]=dict(language=suffix[1:],lines=len(content.splitlines()),size=size,symbols=sorted(symbols,key=lambda z:z[1])[:100],imports=[],used_by=[])
        except (ValueError,SyntaxError,UnicodeError,OSError,RecursionError):
            skipped.append(name)
    for name,node in nodes.items():
        node['imports']=sorted((raw[name]&nodes.keys())-{name})
        for dep in node['imports']: nodes[dep]['used_by'].append(name)
    return dict(snapshot=result['snapshot'],nodes=nodes,skipped=skipped,excluded=result['excluded'],warnings=[i['code'] for i in result['issues'] if i['code'] in ('inventory','lock','scope','private')])

def impact(data,paths,budget):
    nodes=data['nodes']
    if not paths or any(p not in nodes for p in paths) or budget<=0:
        raise ValueError('Choose indexed paths and a positive byte budget')
    pending=deque((p,0) for p in paths)
    depth={}
    while pending:
        p,n=pending.popleft()
        if p in depth: continue
        depth[p]=n
        pending.extend((q,n+1) for q in nodes[p]['used_by'])
    chosen=[]
    used=0
    for p in dict.fromkeys([*paths,*[q for x in paths for q in nodes[x]['imports']],*depth]):
        if used+nodes[p]['size']<=budget:
            chosen.append(p)
            used+=nodes[p]['size']
    return dict(snapshot=data['snapshot'],affected=depth,read_first=chosen,estimated_bytes=used,
                omitted_targets=[p for p in paths if p not in chosen],skipped=data['skipped'])
