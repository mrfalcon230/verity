"""Local change reviews for developers and coding assistants."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
from html import escape
import json
from pathlib import Path
import sqlite3
import sys
from xml.etree import ElementTree
from .guard import check
from .identity import actor

ROLES = {
'architect': ('Map ownership, data boundaries and product constraints. Summarize only necessary files.',
              'حدّد مسؤولية الأجزاء وحدود البيانات وقواعد المنتج والملفات المعنية.'),
'logic': ('Document expected roles, order ownership, currency rounding and duplicate payment handling. Request missing product decisions.',
          'وثّق الأدوار وملكية الطلبات وتقريب مبالغ العملة والتعامل مع تكرار الدفع. اطلب توضيح أي قاعدة غير محسومة.'),
'author': ('Address the assigned issue with a minimal change and a regression test. Keep unrelated work intact. Record the actual file with fix.',
           'عالج الملاحظة بتعديل محدود واختبار يمنع تكرارها. حافظ على باقي الشغل وسجّل الملف الفعلي بأمر fix.'),
'qa': ('Run trusted project tests in your usual isolated CI. Import fresh JUnit XML from outside the tree. Never fabricate evidence.',
       'شغّل اختبارات المشروع الموثوقة في بيئة الاختبار المعزولة المعتادة واستورد تقرير JUnit حديث من خارج المشروع.'),
'reviewer': ('Independently inspect the actual diff and test cases. Reject incomplete changes. Never approve your own work.',
             'راجع الفروق وحالات الاختبار بشكل مستقل وارفض أي تعديل ناقص. لا تعتمد شغلك بنفسك.')}
def require(condition,message):
    if not condition:
        raise ValueError(message)

def stamp():
    return datetime.now(timezone.utc).isoformat()

def junit(path,root):
    require(path.is_file() and not path.is_symlink() and not path.resolve().is_relative_to(root),
            'Use a JUnit file outside the project')
    with path.open('rb') as stream:
        raw=stream.read(8_388_609)
    require(len(raw)<=8_388_608,'JUnit exceeds 8 MiB')
    text=raw.decode('utf-8-sig')
    require('<!' not in text.upper().replace('<![CDATA[','').replace('<!--','') and '\x00' not in text,'Unsupported XML declaration')
    xml=ElementTree.fromstring(text)
    tag=lambda e:e.tag.split('}')[-1]
    require(tag(xml) in ('testsuite','testsuites'),'Expected JUnit')
    nodes=list(xml.iter())
    tests=[e for e in nodes if tag(e)=='testcase']
    bad=sum(tag(e) in ('failure','error','skipped') for e in nodes)
    for e in nodes:
        if tag(e) in ('testsuite','testsuites'):
            bad+=int(any(int(e.get(key,'0'))!=0 for key in ('failures','errors','skipped','disabled')))
    require('tests' not in xml.attrib or int(xml.get('tests'))==len(tests),'Inconsistent test count')
    return dict(passed=bool(tests) and not bad,count=len(tests),sha256=hashlib.sha256(raw).hexdigest(),at=stamp())

def review(args):
    root=Path(args.project).resolve(strict=True)
    folder=Path(args.state).resolve() if args.state else root.parent/('.'+root.name+'-verity')
    require(not folder.resolve().is_relative_to(root),'Keep review data outside the project')
    folder=folder.resolve()
    baseline=folder/'review.db'
    require(not baseline.is_symlink(),'Linked database refused')
    action=args.action
    if action=='init':
        folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    else:
        require(baseline.is_file(),'Run init first')
    with sqlite3.connect(baseline,timeout=10) as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS session (id INTEGER PRIMARY KEY, data TEXT)')
        record=db.execute('SELECT data FROM session WHERE id=1').fetchone()
        files={}
        gate=check(root,getattr(args,'proof',None),files)
        snap=gate['snapshot']
        hashes={p:h for p,(h,size) in files.items()}
        if action=='init':
            require(not record,'Session already exists. Use status')
            state=dict(root=str(root),initial=hashes,issues=[],qa={},events=[])
        else:
            require(record,'Missing session')
            state=json.loads(record[0])
            require(state['root']==str(root),'Project mismatch')
        items=state['issues']
        qa=state['qa']
        fresh=qa.get('snapshot')==snap and qa.get('passed') is True
        if fresh:
            fresh=0 <= (datetime.now(timezone.utc)-datetime.fromisoformat(qa['at'])).total_seconds() <=86400
        if action in ('fix','approve','reject'):
            require(0<args.id<=len(items),'Unknown issue')
            issue=items[args.id-1]
            user=actor(args.by)
        if action=='add':
            name=Path(args.file).as_posix()
            require(name in hashes,'Choose an indexed project file')
            require(0<len(args.title.strip())<=200,'Provide a title up to 200 characters')
            items.append(dict(id=len(items)+1,title=args.title.strip(),file=name,original=hashes[name],status='OPEN',severity=args.severity))
        if action=='fix':
            path=issue['file']
            require(path in hashes and hashes[path]!=issue['original'],'The tracked file must change')
            require(issue.get('approved')!=snap,'Already reviewed')
            issue.update(author=user,change=hashes[path],status='REVIEW',approved=None,reviewer=None)
        if action=='qa':
            require(args.snapshot==snap,'QA snapshot differs from current project')
            state['qa']=qa=dict(**junit(Path(args.junit),root),snapshot=snap)
            fresh=qa['passed']
        if action in ('approve','reject'):
            require(issue['status']=='REVIEW' or (issue['status']=='APPROVED' and (issue['approved']!=snap or issue.get('qa_hash')!=qa.get('sha256'))),'No pending review')
            require(issue['author']!=user,'Self-approval refused')
            if action=='approve':
                require(fresh,'Require passing QA for this snapshot')
                require(hashes.get(issue['file'])==issue['change'],'Record updated fix first')
                issue.update(status='APPROVED',approved=snap,reviewer=user)
            else:
                issue.update(status='OPEN',original=hashes.get(issue['file']),approved=None,reviewer=user)
        if action=='approve':
            issue['qa_hash']=qa['sha256']
        if action in ('init','add','fix','qa','approve','reject'):
            state['events'].append(dict(event=action,id=getattr(args,'id',len(items) if action=='add' else None),
                                        by=getattr(args,'by',None),snapshot=snap,time=stamp(),qa=qa if action=='qa' else None))
            db.execute('INSERT OR REPLACE INTO session VALUES (1,?)',(json.dumps(state),))
        changed=sorted(p for p in set(hashes)|set(state['initial']) if hashes.get(p)!=state['initial'].get(p))
        tasks=[]
        for item in items:
            status=item['status']
            if status=='APPROVED' and (item['approved']!=snap or not fresh or item.get('qa_hash')!=qa.get('sha256')):
                status='STALE'
            if status=='REVIEW' and item['change']!=hashes.get(item['file']):
                status='STALE'
            tasks.append({k:item[k] for k in ('id','title','file','severity')}|dict(status=status))
        pending=sum(t['status']!='APPROVED' for t in tasks)
        status=gate['status']
        if pending or (qa and not qa['passed'] and qa['snapshot']==snap):
            status='BLOCKED'
        elif not fresh and status=='CHECKS_MET':
            status='INCOMPLETE'
        result=dict(status=status,snapshot=snap,files=len(files),changes=changed,issues=tasks,
                    qa_current=fresh,qa_count=qa.get('count',0),checks=gate['issues'],excluded=gate['excluded'],
                    types=dict(Counter(Path(p).suffix.lower() or '-' for p in files).most_common(12)))
        if action=='history':
            result['events']=state['events']
        if action=='brief':
            result['role']=args.role
            result['instructions']=ROLES[args.role][args.lang=='ar']
        if action=='report':
            name=folder/('report-'+args.lang+'.html')
            require(not name.is_symlink(),'Linked output refused')
            import tempfile,os
            with tempfile.NamedTemporaryFile(mode='w',encoding='utf8',dir=folder,delete=False) as out:
                out.write(page(result,args.lang))
            os.replace(out.name,name)
            result['report']=str(name)
        return result

def page(result,lang):
    ar=lang=='ar'
    tr=lambda a,b:a if ar else b
    esc=lambda s:escape(str(s))
    cards=''.join(f'<div><strong>{v}</strong>{k}</div>' for k,v in [
        (tr('ملفات','Files'),result['files']),(tr('ملفات تغيرت','Changed files'),len(result['changes'])),
        (tr('بانتظار الاعتماد','Pending'),sum(t['status']!='APPROVED' for t in result['issues'])),
        (tr('اختبارات حالية ناجحة','Current passing tests'),result['qa_count'] if result['qa_current'] else 0)])
    tasks=''.join(f"<li><code>#{t['id']} · {t['status']} · {t['severity']}</code><p>{esc(t['title'])}</p><bdi>{esc(t['file'])}</bdi></li>" for t in result['issues'])
    checks=''.join(f"<li><code>{t['level']}</code> {esc(t[lang])} <bdi>{esc(t['path'])}</bdi></li>" for t in result['checks'])
    paths=''.join('<li><bdi>'+esc(p)+'</bdi></li>' for p in result['changes'])
    empty=tr('لا توجد بنود مسجلة','No entries recorded')
    return f"""<!doctype html><html lang="{lang}" dir="{tr('rtl','ltr')}"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'"><title>Verity Studio</title>
<style>body{{margin:auto;padding:5vw;max-width:940px;font:16px/1.6 system-ui;background:#101413;color:#ecf4ef;overflow-wrap:anywhere}}header{{color:#8bf6bb;font-weight:700}}section{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}}div,li{{padding:16px;background:#1b2421;border-radius:12px;margin:5px 0}}strong{{display:block;font-size:32px}}code,h1{{color:#ffc87d}}ul{{padding:0;list-style:none}}bdi,small{{color:#b0c8be}}</style>
<header>VERITY / STUDIO</header><h1>{result['status']}</h1><small>SHA-256 · {result['snapshot']}</small>
<section>{cards}</section><h2>{tr('مراجعة التعديلات','Review queue')}</h2><ul>{tasks or empty}</ul>
<h2>{tr('متطلبات النشر','Release checks')}</h2><ul>{checks or empty}</ul>
<h2>{tr('منذ بداية المراجعة','Changes since initialization')}</h2><ul>{paths or empty}</ul>
<small>{tr('يعتمد التقرير على سجلات مقدمة من فريق المشروع.','This report relies on project-supplied records.')}</small></html>"""

def parser():
    p=argparse.ArgumentParser(prog='verity',description=__doc__,epilog='Additional commands: lab, delta, workspace, tools, arena, agent, ux, repeats, perf. Use COMMAND --help.')
    actions=p.add_subparsers(dest='action',required=True)
    for name in ['init','status','brief','add','fix','qa','approve','reject','history','report','gate']:
        sub=actions.add_parser(name)
        sub.add_argument('project')
        sub.add_argument('--state')
        sub.add_argument('--lang',choices=['ar','en'],default='ar')
        sub.add_argument('--json',action='store_true')
        if name in ('gate','status','report'):
            sub.add_argument('--proof')
        if name=='brief':
            sub.add_argument('role',choices=ROLES)
        if name=='add':
            sub.add_argument('file')
            sub.add_argument('title')
            sub.add_argument('--severity',choices=['low','medium','high','critical'],default='medium')
        if name in ('fix','approve','reject'):
            sub.add_argument('id',type=int)
            sub.add_argument('--by',required=True)
        if name=='qa':
            sub.add_argument('junit')
            sub.add_argument('--snapshot',required=True)
    return p

def main(argv=None):
    if hasattr(sys.stdout,'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    import experience,performance,maintain,agentflow,arena,toolkit,console,delta,lab
    argv=sys.argv[1:] if argv is None else argv
    extra={'lab':lab.main,'delta':delta.main,'workspace':console.main,'tools':toolkit.main,'arena':arena.main,'agent':agentflow.main,'ux':experience.main,'perf':performance.main,'repeats':maintain.main}
    if argv and argv[0] in extra:
        return extra[argv[0]](argv[1:])
    a=parser().parse_args(argv)
    try:
        r=review(a)
    except (OSError,ValueError,RuntimeError,sqlite3.Error,ElementTree.ParseError,TypeError,KeyError,OverflowError,RecursionError) as e:
        print(json.dumps(dict(status='INPUT_ERROR',error=str(e)[:200])))
        return 3
    if a.json or a.action in ('brief','history'):
        print(json.dumps(r,ensure_ascii=False,indent=2))
    else:
        print('Verity Studio  / ',r['status'])
        print('SHA256',r['snapshot'])
        print('Files',r['files'],' Changed',len(r['changes']),' QA',r['qa_current'])
        for t in r['issues']:
            print('#',t['id'],t['status'],json.dumps(t['title'],ensure_ascii=False))
        for t in r['checks']:
            print(t['level'],t[a.lang],ascii(t['path']))
        if 'report' in r:
            print(r['report'])
    if a.action=='gate':
        return {'BLOCKED':1,'INCOMPLETE':2,'CHECKS_MET':0}[r['status']]
    return int(a.action=='qa' and not r['qa_current'])

if __name__=='__main__':
    sys.exit(main())
