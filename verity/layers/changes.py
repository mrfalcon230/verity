"""Explicit, reversible text edits in an isolated working tree."""
from pathlib import Path
import hashlib,json,tempfile,os,stat
from .arena import need,doc,save

def sha(b):
    return hashlib.sha256(b).hexdigest()
def target(root,name):
    need(isinstance(name,str) and name and '\\' not in name and ':' not in name and not Path(name).is_absolute(),'Use a relative path')
    path=root
    for part in name.split('/'):
        need(part not in ('','.','..','.git') and not part.lower().startswith('.env'),'Reserved path')
        path=path/part
        need(not path.is_symlink() and path.resolve().is_relative_to(root),'Linked or escaped path')
    need(path.is_file() and path.stat().st_size<=2_000_000 and path.stat().st_nlink==1,'Expected regular text file up to 2MB')
    return path

def replace_file(path,data):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(data)
        temp=Path(f.name)
    try:
        os.chmod(temp,stat.S_IMODE(path.stat().st_mode))
        os.replace(temp,path)
    finally:
        temp.unlink(missing_ok=True)

def transaction(items):
    written=[]
    try:
        for path,before,after in items:
            need(path.read_bytes()==before,'Concurrent change detected')
            replace_file(path,after)
            written.append((path,before,after))
    except Exception:
        for path,before,after in reversed(written):
            if path.read_bytes()==after: replace_file(path,before)
        raise

def change(project,patch,backup=None,apply=False):
    root=Path(project).resolve(strict=True)
    edits=doc(patch)['edits']
    need(isinstance(edits,list) and 0<len(edits)<=100,'Expected 1 to 100 edits')
    pending={}
    for edit in edits:
        p=target(root,edit['file'])
        if p not in pending:
            b=p.read_bytes()
            need(b'\x00' not in b,'Binary file')
            pending[p]=(b,b.decode('utf8'))
        before,text=pending[p]
        need(sha(before)==edit['sha256'],'Input changed since authoring')
        old,new=edit['old'],edit['new']
        need(old and text.count(old)==1 and old!=new and '\x00' not in new,'Expected exactly one matching text span')
        next_text=text.replace(old,new,1)
        need(len(next_text.encode())<=2_000_000,'Result too large')
        pending[p]=(before,next_text)
    items=[(p,b,t.encode()) for p,(b,t) in pending.items()]
    index=[dict(file=p.relative_to(root).as_posix(),before=sha(b),after=sha(a)) for p,b,a in items]
    if apply:
        need(backup and not backup.resolve().is_relative_to(root),'Choose a new backup folder outside project')
        backup.mkdir(parents=True,mode=0o700,exist_ok=False)
        for i,(p,b,a) in enumerate(items):
            (backup/str(i)).write_bytes(b)
        save(backup/'restore.json',dict(root=str(root),files=index))
        transaction(items)
    return dict(status='APPLIED_UNVERIFIED' if apply else 'PREVIEW',files=index)

def restore(project,folder,apply=False):
    root=Path(project).resolve(strict=True)
    need(not folder.resolve().is_relative_to(root),'Use external backup')
    index=doc(folder/'restore.json')
    need(str(root)==index['root'],'Different project')
    items=[]
    for i,row in enumerate(index['files']):
        p=target(root,row['file'])
        current=p.read_bytes()
        b=(folder/str(i)).read_bytes()
        need(sha(current)==row['after'] and sha(b)==row['before'],'Later edits or changed backup. Restore refused.')
        items.append((p,current,b))
    if apply: transaction(items)
    return dict(status='RESTORED' if apply else 'PREVIEW',files=len(items))
