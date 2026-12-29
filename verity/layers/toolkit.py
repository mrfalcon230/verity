"""Offline helpers for host agents. Extensions contain data only."""
from pathlib import Path,PurePosixPath
from itertools import combinations
import argparse, json, re, sqlite3, math
from .arena import doc,need,number,save,sha
from datetime import datetime,timezone

def route(data):
    agents=data['agents']
    tasks=data['tasks']
    need(isinstance(agents,dict) and agents and tasks,'Empty schedule')
    need(all(isinstance(v,list) for v in agents.values()),'Expected arrays of skills')
    todo={t['id']:t for t in tasks}
    need(len(todo)==len(tasks),'Duplicate task')
    completed=set()
    batches=[]
    for t in tasks:
        need(isinstance(t['writes'],list) and isinstance(t.get('after',[]),list),'Invalid task')
        for name in t['writes']:
            need(name and not name.startswith('/') and '..' not in name.split('/') and '\\' not in name,'Use relative paths')
    def clashes(x,y):
        for a in x:
            for b in y:
                u,v=PurePosixPath(a.casefold()),PurePosixPath(b.casefold())
                if u.is_relative_to(v) or v.is_relative_to(u):
                    return True
        return False
    while todo:
        assignments={}
        files=[]
        ready=[t for t in todo.values() if set(t.get('after',[]))<=completed]
        choices=lambda t:[a for a in agents if t['skill'] in agents[a] and a not in t.get('exclude',[])]
        for t in sorted(ready,key=lambda t:(len(choices(t)),t['id'])):
            available=[a for a in choices(t) if a not in assignments]
            if available and not clashes(t['writes'],files):
                worker=min(available,key=lambda a:(len(agents[a]),a))
                assignments[worker]=t['id']
                files+=t['writes']
        if not assignments: break
        batches.append(assignments)
        for name in assignments.values():
            completed.add(name)
            del todo[name]
    return dict(batches=batches,blocked=list(todo),status='INCOMPLETE' if todo else 'PLANNED')

def capacity(data):
    rows=[]
    for scenario in data['options']:
        traffic=number(data['peak_rps'])
        rate=number(scenario['measured_rps_per_instance'])
        utilization=number(data['target_utilization'])
        need(traffic>0 and rate>0 and 0<utilization<=1,'Invalid capacity inputs')
        spare=scenario.get('spares',0)
        need(type(spare)==int and spare>=0,'Invalid spare count')
        n=math.ceil(traffic/(rate*utilization))+spare
        cost=n*number(scenario['hourly_usd'])*number(data['hours'])+number(scenario['fixed_usd'])+number(data['transfer_gb'])*number(scenario['usd_per_gb'])
        cap=number(scenario['shared_limit_rps'])
        rows.append(dict(option=scenario['name'],instances=n,estimated_usd=round(cost,2),shared_bottleneck=traffic>cap,within_budget=cost<=number(data['budget_usd'])))
    need(rows,'No options')
    return dict(model='linear estimate, shared limit checked separately',options=rows)

def payments(data):
    """Check exported, sanitized order records without connecting to a processor."""
    issues=[]
    seen=set()
    for row in data['orders']:
        oid=row['id']
        need(oid and oid not in seen,'Duplicate order')
        seen.add(oid)
        expected=row['amount_minor']
        need(type(expected)==int and expected>0 and row['currency'],'Invalid money')
        ids={}
        paid=refunded=deliveries=0
        for event in row['events']:
            key=event['id']
            kind=event['kind']
            amount=event['minor']
            need(key and type(amount)==int and amount>=0,'Invalid event')
            if key in ids:
                if ids[key]!=event or kind=='fulfill':
                    issues.append([oid,'conflicting_or_repeated_effect'])
                continue
            ids[key]=event
            if event['currency']!=row['currency']:
                issues.append([oid,'currency_mismatch'])
            if kind=='capture':
                paid+=amount
            elif kind=='refund':
                refunded+=amount
            elif kind=='fulfill':
                deliveries+=1
                if paid-refunded!=expected or deliveries>1:
                    issues.append([oid,'invalid_fulfillment'])
            elif kind not in ('pending','failed','cancelled'):
                raise ValueError('Unknown event kind')
            if paid>expected or refunded>paid:
                issues.append([oid,'amount_violation'])
        if not ids: issues.append([oid,'missing_events'])
        if paid==expected and not refunded and deliveries==0:
            issues.append([oid,'unfulfilled'])
    need(seen,'Empty ledger')
    return dict(status='REVIEW' if issues else 'CHECKS_MET',orders=len(seen),issues=issues)

def plugins(d):
    need(d['version']==1 and d['rules'],'Expected v1 metric rules')
    results={}
    for rule in d['rules']:
        k=rule['metric']
        need(k not in results and rule['comparison'] in ('min','max'),'Duplicate or invalid rule')
        limit=number(rule['limit'])
        if k not in d['measurements']:
            results[k]='MISSING'
        else:
            v=number(d['measurements'][k])
            good=v<=limit if rule['comparison']=='max' else v>=limit
            results[k]='MET' if good else 'MISSED'
    return dict(results=results,status='CHECKS_MET' if set(results.values())=={'MET'} else 'INCOMPLETE')

def deps(before,after):
    def items(p):
        lock=doc(p)
        if 'packages' in lock and isinstance(lock['packages'],dict):
            return {k:v.get('version','unknown') for k,v in lock['packages'].items() if k}
        if isinstance(lock.get('packages'),list):
            return {i['name']:i['version'] for i in lock['packages']+lock.get('packages-dev',[])}
        raise ValueError('Expected npm v2/v3 or Composer lock')
    a,b=items(before),items(after)
    return dict(added=sorted(b.keys()-a.keys()),removed=sorted(a.keys()-b.keys()),changed={k:[a[k],b[k]] for k in sorted(a.keys()&b.keys()) if a[k]!=b[k]})

def database(file):
    need(file.is_file() and not file.is_symlink(),'Use a trusted static SQLite snapshot')
    c=sqlite3.connect(file.resolve().as_uri()+'?mode=ro',uri=True)
    try:
        c.execute('PRAGMA trusted_schema=OFF')
        c.execute('PRAGMA query_only=ON')
        suggestions=[]
        for (name,) in c.execute("select name from sqlite_schema where type='table' and name not like 'sqlite_%' and sql not like 'CREATE VIRTUAL%'"):
            keys={}
            for fid,seq,col in c.execute('select id,seq,"from" from pragma_foreign_key_list(?) order by id,seq',(name,)):
                keys.setdefault(fid,[]).append(col)
            indexes=[[x[0] for x in c.execute('select name from pragma_index_info(?) order by seqno',(idx,))] for (idx,) in c.execute("select name from pragma_index_list(?) where partial=0",(name,))]
            indexes.append([row[0] for row in c.execute('select name from pragma_table_info(?) where pk>0 order by pk',(name,))])
            for cols in keys.values():
                if not any(idx[:len(cols)]==cols for idx in indexes):
                    suggestions.append(dict(table=name,review_index_prefix=cols))
        return dict(status='REVIEW',suggestions=suggestions)
    finally:
        c.close()

def release(files):
    items=[]
    for p in files:
        need(not p.is_symlink() and p.is_file(),'Expected regular file')
        import hashlib
        h=hashlib.sha256()
        with p.open('rb') as f:
            for chunk in iter(lambda:f.read(65536),b''):
                h.update(chunk)
        items.append(dict(name=p.name,size=p.stat().st_size,sha256=h.hexdigest()))
    need(len(set(x['name'] for x in items))==len(items),'Duplicate release filename')
    return dict(artifacts=items)

def main(argv):
    p=argparse.ArgumentParser(prog='verity tools')
    sub=p.add_subparsers(dest='op',required=True)
    funcs=dict(route=route,capacity=capacity,payments=payments,metrics=plugins)
    for key in [*funcs,'database','memory','docs','deps','visual','browser']:
        q=sub.add_parser(key)
        q.add_argument('file',type=Path)
        if key in ('deps','visual'): q.add_argument('after',type=Path)
        if key in ('visual','browser','docs'): q.add_argument('output',type=Path)
        if key=='browser': q.add_argument('--trusted-local',action='store_true')
        if key=='memory': q.add_argument('--note')
    for key in ['release','verify-release']:
        q=sub.add_parser(key)
        q.add_argument('manifest',type=Path)
        q.add_argument('files',type=Path,nargs='+')
    a=p.parse_args(argv)
    try:
        if a.op in funcs: data=funcs[a.op](doc(a.file))
        elif a.op=='database': data=database(a.file)
        elif a.op=='deps': data=deps(a.file,a.after)
        elif a.op=='memory':
            need(not a.file.is_symlink(),'Linked memory refused')
            if a.note:
                need(len(a.note)<=2000,'Note too long')
                with a.file.open('a',encoding='utf8') as f:
                    f.write(json.dumps(dict(time=datetime.now(timezone.utc).isoformat(),note=a.note))+'\n')
            data=dict(history=[json.loads(x) for x in a.file.read_text(encoding='utf8').splitlines()])
        elif a.op=='docs':
            plan=doc(a.file)
            rows=['# Project handoff', 'Snapshot '+plan['snapshot']]
            for t in plan['tasks']:
                rows+=['## '+t['task']+' / '+t['status'], t['instruction']]+['- '+v for v in t['acceptance']]
            save(a.output,'\n\n'.join(rows))
            data=dict(tasks=len(plan['tasks']))
        elif a.op in ('visual','browser'):
            import visualqa
            data=visualqa.compare(a.file,a.after,a.output) if a.op=='visual' else visualqa.capture(a.file,a.output,a.trusted_local)
        else:
            data=release(a.files)
            if a.op=='release': save(a.manifest,data)
            else: need(doc(a.manifest)==data,'Release mismatch')
        print(json.dumps(data,ensure_ascii=False,indent=2,allow_nan=False))
        return 2 if data.get('status') in ('INCOMPLETE','REVIEW') else 0
    except Exception as e:
        print(json.dumps(dict(status='INPUT_ERROR',error=str(e)[:180])))
        return 3
