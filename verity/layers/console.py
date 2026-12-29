"""Offline project console and status handoff."""
import json,argparse,hashlib,zipfile,sys
from types import SimpleNamespace
from pathlib import Path
from datetime import datetime,timezone
from .arena import need,save,doc
from . import designkit,advisor
from . import graph,changes,agentflow,atlas

def model(project,state=None,slots=4):
    root=Path(project).resolve(strict=True)
    args=SimpleNamespace(op='next',project=str(root),state=state)
    session=agentflow.run(args)
    data=graph.graph(root)
    need(session['snapshot']==data['snapshot'],'Source changed during capture')
    plan=doc(Path(session['guide']).parent/'plan.json')
    phases=atlas.dispatch([dict(t,status='pending') for t in session['tasks']],slots)['phases']
    phase={j['id']:w['phase'] for w in phases for batch in w['batches'] for j in batch}
    latest={e['task']:e for e in plan['events'] if e['snapshot']==session['snapshot']}
    for t in session['tasks']:
        t['phase']=phase[t['task']]
        t['attachments']=len(latest.get(t['task'],{}).get('refs',{}))
    return dict(title=root.name,profile=session['profile'],snapshot=session['snapshot'],tasks=session['tasks'],
        graph=data,architecture=advisor.analyze(data),phases=list(dict.fromkeys(w['phase'] for w in phases)),
        history=[dict(task=e['task'],status=e['result'],at=e['at'],current=e['snapshot']==session['snapshot']) for e in plan['events'][-100:]],
        created=datetime.now(timezone.utc).isoformat(),demo=False)

def render(data):
    if zipfile.is_zipfile(sys.argv[0]):
        with zipfile.ZipFile(sys.argv[0]) as z:
            page=z.read('dashboard.html').decode()
    else:
        page=Path(__file__).with_name('dashboard.html').read_text(encoding='utf8')
    payload=json.dumps(data,ensure_ascii=True,separators=(',',':')).replace('<','\\u003c').replace('>','\\u003e').replace('&','\\u0026')
    return page.replace('/*SESSION*/null',payload)

def dashboard(project,state,out,slots):
    d=model(project,state,slots)
    need(not out.resolve().is_relative_to(Path(project).resolve()),'Save dashboard outside project')
    need(not out.is_symlink() and (not out.exists() or out.read_bytes().startswith(b'<!doctype html><!-- Verity 8 -->')),'Choose a new dashboard filename')
    agentflow.write(out,render(d))
    return dict(output=str(out.resolve()),files=len(d['graph']['nodes']),tasks=len(d['tasks']),snapshot=d['snapshot'])

def main(argv):
    p=argparse.ArgumentParser(prog='verity workspace')
    sub=p.add_subparsers(dest='op',required=True)
    for name in ('graph','impact','dashboard','edit','restore','handoff','hash'):
        q=sub.add_parser(name)
        q.add_argument('project',type=Path)
        if name=='impact':
            q.add_argument('paths',nargs='+')
            q.add_argument('--bytes',type=int,default=64000)
        if name in ('dashboard','handoff'):
            q.add_argument('--state')
            q.add_argument('--slots',type=int,default=4)
        if name=='dashboard': q.add_argument('output',type=Path)
        if name in ('edit','restore','hash'):
            q.add_argument('input')
            if name!='hash':q.add_argument('--apply',action='store_true')
        if name=='edit': q.add_argument('--backup',type=Path)
    q=sub.add_parser('design')
    q.add_argument('style',choices=designkit.styles)
    q.add_argument('out',type=Path)
    sub.add_parser('ux').add_argument('matrix',type=Path)
    a=p.parse_args(argv)
    try:
        if a.op=='design': r=designkit.export(a.style,a.out)
        elif a.op=='ux': r=designkit.review(a.matrix)
        elif a.op=='graph': r=graph.graph(a.project)
        elif a.op=='impact': r=graph.impact(graph.graph(a.project),a.paths,a.bytes)
        elif a.op=='dashboard': r=dashboard(a.project,a.state,a.output,a.slots)
        elif a.op=='hash': r=dict(sha256=changes.sha(changes.target(a.project.resolve(),a.input).read_bytes()))
        elif a.op=='edit': r=changes.change(a.project,Path(a.input),a.backup,a.apply)
        elif a.op=='restore': r=changes.restore(a.project,Path(a.input),a.apply)
        else:
            d=model(a.project,a.state,a.slots)
            trace=d['history']
            loops=[]
            for t in d['tasks']:
                events=[e for e in trace if e['task']==t['task'] and e['current']]
                if len(events)>=2 and all(x['status'] in ('blocked','failed') for x in events[-2:]):loops.append(t['task'])
            dispatch=atlas.dispatch([t for t in d['tasks'] if t['task'] not in loops and not (loops and t['task']=='review')],a.slots)
            r=dict(snapshot=d['snapshot'],needs_human=loops,dispatch=dispatch,coverage_warnings=d['graph']['warnings'],
                   status='REVIEW' if loops else 'PLANNED')
        print(json.dumps(r,ensure_ascii=False,indent=2))
        return 2 if r.get('needs_human') or r.get('skipped') else 0
    except (OSError,ValueError,TypeError,AttributeError,KeyError,RuntimeError,RecursionError) as exc:
        print(json.dumps(dict(status='INPUT_ERROR',error=str(exc)[:160])))
        return 3
