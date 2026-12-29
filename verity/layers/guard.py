"""Offline pre-release checks. No project imports, subprocesses, network or writes."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys

SKIP={'.git','.venv','venv','node_modules','vendor','__pycache__','.next','.pytest_cache'}
LOCK={'package.json':('package-lock.json','npm-shrinkwrap.json','yarn.lock','pnpm-lock.yaml','bun.lock','bun.lockb'),
      'composer.json':('composer.lock',),'pyproject.toml':('poetry.lock','uv.lock','pdm.lock','pylock.toml','requirements.lock'),
      'Cargo.toml':('Cargo.lock',),'Gemfile':('Gemfile.lock',),'go.mod':('go.sum',),'Pipfile':('Pipfile.lock',)}
NOTES={
 'inventory':('Fix unreadable, linked or oversized inputs and retry.','راجع الملفات غير المقروءة والروابط والأحجام ثم أعد الفحص.'),
 'private':('Exclude private configuration and keys from the release. Review any prior exposure.','استبعد ملفات الإعدادات الخاصة والمفاتيح من حزمة النشر وراجع أي مشاركة سابقة.'),
 'lock':('Check the lockfile or document the workspace dependency policy.','راجع ملف تثبيت الإصدارات أو سياسة الحزم في المشروع متعدد المجلدات.'),
 'scope':('No supported dependency manifest found. Review this stack separately.','لم أجد ملف حزم مدعوم. راجع تقنية المشروع بشكل منفصل.'),
 'tests':('Supply a fresh passing test summary for this snapshot.','أرفق ملخص اختبارات ناجحة وحديثة لنفس نسخة المشروع.'),
 'source':('Supply a fresh source review summary for this snapshot.','أرفق نتيجة مراجعة الكود لنفس نسخة المشروع.'),
 'dependencies':('Supply a fresh dependency audit for this snapshot.','أرفق نتيجة مراجعة الحزم لنفس نسخة المشروع.'),
 'secrets':('Supply a fresh secret scanning summary for this snapshot.','أرفق نتيجة فحص الأسرار لنفس نسخة المشروع.'),
 'evidence':('Review summary is missing, malformed, outdated or for another snapshot.','ملخص المراجعة ناقص أو قديم أو يخص نسخة مختلفة.'),
 'open':('Resolve reported findings or failed tests before release.','عالج النتائج المفتوحة أو الاختبارات الفاشلة قبل النشر.')}
def unique(pairs):
    result=dict(pairs)
    if len(result)!=len(pairs):
        raise ValueError()
    return result

def check(project,proof=None,inventory=None):
    root=Path(project).resolve(strict=True)
    if not root.is_dir():
        raise ValueError()
    issues=[]
    def add(code,path='',level='INCOMPLETE'):
        issues.append(dict(code=code,path=path,level=level,en=NOTES[code][0],ar=NOTES[code][1]))
    entries={}
    omissions=set()
    total=0
    def error(_):
        add('inventory')
    for base,dirs,files in os.walk(root,onerror=error):
        folder=Path(base)
        for name in list(dirs):
            p=folder/name
            if p.is_symlink() or getattr(p,'is_junction',lambda:False)():
                dirs.remove(name)
                add('inventory',p.relative_to(root).as_posix())
            elif name in SKIP:
                dirs.remove(name)
                omissions.add(name)
        for name in sorted(files):
            p=folder/name
            rel=p.relative_to(root).as_posix()
            low=name.lower()
            if ((low=='.env' or low.startswith('.env.')) and low not in ('.env.example','.env.sample','.env.template')) or low.endswith(('.p12','.pfx','.key')) or low in ('id_rsa','id_ed25519'):
                add('private',rel,'BLOCKED')
            try:
                if p.is_symlink() or not p.is_file():
                    raise ValueError()
                size=p.stat().st_size
                total+=size
                if size>64*1024**2 or total>512*1024**2 or len(entries)>=30000:
                    raise ValueError()
                h=hashlib.sha256()
                with p.open('rb') as f:
                    for chunk in iter(lambda:f.read(65536),b''):
                        h.update(chunk)
                entries[rel]=(h.hexdigest(),size)
            except (OSError,ValueError):
                add('inventory',rel)
    if inventory is not None:
        inventory.update(entries)
    manifests=0
    for rel in sorted(entries):
        p=Path(rel)
        if p.name in LOCK or p.name=='requirements.txt':
            manifests+=1
            if p.name=='requirements.txt':
                lines=(root/rel).read_text(encoding='utf-8-sig').splitlines()
                specs=[s.split('#')[0].strip() for s in lines if s.split('#')[0].strip()]
                if not specs or any(not re.fullmatch(r'[\w.-]+(?:\[[\w.,-]+\])?\s*==\s*[\w.+-]+',s) for s in specs):
                    add('lock',rel)
            elif not any(entries.get((p.parent/n).as_posix(),('',0))[1]>0 for n in LOCK[p.name]):
                add('lock',rel)
    if not manifests:
        add('scope')
    snapshot=hashlib.sha256(json.dumps(entries,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    summaries={}
    if proof:
        try:
            file=Path(proof)
            if file.is_symlink() or not file.is_file() or file.stat().st_size>1024**2 or file.resolve().is_relative_to(root):
                raise ValueError()
            doc=json.loads(file.read_text(encoding='utf-8-sig'),object_pairs_hook=unique)
            age=(datetime.now(timezone.utc)-datetime.fromisoformat(doc['created_utc'].replace('Z','+00:00'))).total_seconds()
            if not 0<=age<=86400 or doc['snapshot']!=snapshot or not isinstance(doc['checks'],dict):
                raise ValueError()
            summaries=doc['checks']
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError):
            add('evidence')
    for key in ('tests','source','dependencies','secrets'):
        item=summaries.get(key)
        if not isinstance(item,dict) or item.get('completed') is not True or type(item.get('examined')) is not int or item['examined']<=0 or type(item.get('unresolved')) is not int or item['unresolved']<0:
            add(key)
        elif item['unresolved']:
            add('open',key,'BLOCKED')
    return dict(status='BLOCKED' if any(i['level']=='BLOCKED' for i in issues) else ('INCOMPLETE' if issues else 'CHECKS_MET'),
                snapshot=snapshot,files=len(entries),manifests=manifests,excluded=sorted(omissions),issues=issues)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project')
    parser.add_argument('--proof')
    parser.add_argument('--json',action='store_true')
    parser.add_argument('--lang',choices=['en','ar'],default='ar')
    args=parser.parse_args()
    try:
        result=check(args.project,args.proof)
    except (OSError,ValueError,RuntimeError):
        print('{"status":"INPUT_ERROR"}')
        return 3
    if args.json:
        print(json.dumps(result,ensure_ascii=False,indent=2))
    else:
        print(result['status'],result['files'],'files',result['manifests'],'manifests')
        print('SHA256',result['snapshot'])
        print('Excluded',result['excluded'])
        for i in result['issues']:
            print(i['level'],i['code'],ascii(i['path']),i[args.lang])
    return {'BLOCKED':1,'INCOMPLETE':2,'CHECKS_MET':0}[result['status']]

if __name__=='__main__':
    if hasattr(sys.stdout,'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    sys.exit(main())
