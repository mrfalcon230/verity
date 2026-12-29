"""Compare two local evidence directories, without executing project code."""
import argparse, json, re
from pathlib import Path
from html import escape
from xml.etree.ElementTree import ParseError
from .arena import need, save, doc, test_results, sha, fingerprint
from .performance import import_summary, number
from .designkit import review

def collect(folder):
    need(folder.is_dir() and not folder.is_symlink(),'Expected a local run directory')
    tests=test_results(folder/'tests.xml')
    perf=folder/'perf.json'
    ux=folder/'review.json'
    files=[folder/'tests.xml']
    metrics=None
    if perf.exists() or perf.is_symlink():
        files.append(perf)
        metrics=import_summary(perf)
    if ux.exists() or ux.is_symlink():
        files.append(ux)
        gaps=set(review(ux)['skipped'])
        for r in doc(ux):
            key=(r['width'],r['locale'],r['check'])
            name='UX / '+' / '.join(map(str,key))
            need(name not in tests,'Reserved UX case name')
            tests[name]=r['result'] if key not in gaps or r['result']!='passed' else 'missing evidence'
            if key not in gaps:
                files.append(folder/r['evidence'])
    return dict(cases=tests,metrics=metrics,hashes={p.relative_to(folder).as_posix():sha(p) for p in set(files)})

def stamp(project,folder,expected,environment,workload):
    need(not folder.resolve().is_relative_to(project.resolve()),'Store evidence outside project')
    need(environment.strip() and workload.strip(),'Specify environment and workload')
    need(expected==fingerprint(project),'Project changed since test start')
    data=collect(folder)
    need(expected==fingerprint(project),'Project changed during capture')
    manifest=dict(version=1,snapshot=expected,environment=environment,workload=workload,hashes=data['hashes'])
    save(folder/'stamp.json',manifest)
    return manifest

def load(folder):
    record=doc(folder/'stamp.json')
    need(record['version']==1 and re.fullmatch('[0-9a-f]{64}',record['snapshot']),'Invalid stamp')
    need(all(isinstance(record[k],str) and record[k].strip() for k in ('environment','workload')),'Missing context')
    data=collect(folder)
    need(data['hashes']==record['hashes'],'Evidence changed since stamp')
    return record,data

def compare(before,after,project,limit=500,tolerance=5,min_samples=100,require_perf=False,require_ux=False):
    need(before.resolve()!=after.resolve(),'Choose two run folders')
    need(number(limit)>0 and number(tolerance)<=100 and type(min_samples)==int and min_samples>0,'Invalid policy')
    a,x=load(before)
    b,y=load(after)
    blockers=[]
    def gate(ok,reason):
        if not ok: blockers.append(reason)
    gate(fingerprint(project)==b['snapshot'],'stale-project')
    for k in ('environment','workload'):
        gate(a[k]==b[k],'different-'+k)
    rows=[]
    for key in sorted(x['cases'].keys()|y['cases'].keys()):
        old=x['cases'].get(key,'absent')
        new=y['cases'].get(key,'absent')
        if new=='absent': kind='removed'
        elif old=='absent': kind='added'
        elif old==new: kind='unchanged'
        elif new=='passed': kind='recovered'
        elif old=='passed': kind='regressed'
        else: kind='changed'
        rows.append(dict(name=key,before=old,after=new,change=kind))
    gate(all(row['after']=='passed' for row in rows),'unresolved-cases')
    ux=all('review.json' in d['hashes'] for d in (x,y))
    gate(not require_ux or ux,'missing-ux')
    p,q=x['metrics'],y['metrics']
    if p or q or require_perf:
        gate(bool(p and q),'missing-perf')
        if p and q:
            gate(p['samples']==q['samples'] and q['samples']>=min_samples,'sample-mismatch')
            gate(q['errors']==0,'request-errors')
            gate(q['p95_ms']<=limit,'latency-limit')
            gate(q['p95_ms']<=p['p95_ms']*(1+tolerance/100)+1e-9,'latency-regression')
    return dict(status='REVIEW' if blockers else 'CHECKS_PASSED',blockers=blockers,
                comparable=not any(s.startswith('different-') or s in ('sample-mismatch','stale-project','missing-perf') for s in blockers),
                snapshots=[a['snapshot'],b['snapshot']],performance=[p,q],ux_both=ux,
                policy=dict(max_ms=limit,tolerance_percent=tolerance,min_samples=min_samples,require_perf=require_perf,require_ux=require_ux),rows=rows)

def render(d):
    counts=lambda k:sum(r['change']==k for r in d['rows'])
    stats=''.join(f'<div>{label}<strong>{counts(k)}</strong></div>' for label,k in [('اتصلحت','recovered'),('اتراجعت','regressed'),('اتضافت','added'),('اختفت','removed')])
    def metric(m):
        return 'غير متاح' if not m else f"{m['p95_ms']} ms · {m['samples']} طلب · أخطاء {m['errors']}"
    table=''
    for r in sorted(d['rows'],key=lambda r:(r['after']=='passed',r['change']=='unchanged',r['name'])):
        cells=''.join('<td dir="auto">'+escape(r[k])+'</td>' for k in ('name','before','after','change'))
        table+='<tr class="'+('ok' if r['after']=='passed' else 'bad')+'">'+cells+'</tr>'
    return """<!doctype html><html dir="rtl" lang="ar"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Verity / Delta</title><style>
*{box-sizing:border-box}body{background:#f6f4eb;color:#142723;font:16px/1.7 system-ui;margin:0 auto;padding:4vw;max-width:1100px}
header,section{display:flex;align-items:center;justify-content:space-between;gap:1rem;flex-wrap:wrap;border-bottom:2px solid;padding:1rem 0}
header{font-weight:bold;direction:ltr}h1{font-size:clamp(2rem,6vw,4rem);margin:1rem 0}strong{display:block;font-size:2.4rem;line-height:1.3}
aside{background:#123c33;color:white;padding:1rem;border-radius:6px}input{padding:.75rem;border:1px solid;background:transparent;color:inherit;font:inherit;max-width:100%}
table{width:100%;border-collapse:collapse;text-align:start}td,th{text-align:start;padding:.75rem;border-bottom:1px solid #acb6ad;overflow-wrap:anywhere}
.bad{background:#ffe0ce;color:#722306}code{overflow-wrap:anywhere}article{overflow:auto}td:first-child{min-width:150px}label{cursor:pointer}
@media(max-width:600px){td,th{padding:.4rem;font-size:.85rem}section div{width:45%}}
</style><header>Verity / 07 <b>"""+d['status']+"""</b></header><h1>إيه اللي اتغيّر؟</h1>
<aside>"""+(' · '.join(d['blockers']) or 'اجتازت السجلات الشروط المحددة فقط')+"""</aside><section>"""+stats+"""</section>
<p>زمن الاستجابة P95 قبل التغيير · """+metric(d['performance'][0])+"""<br>بعد التغيير · """+metric(d['performance'][1])+"""</p>
<p>"""+('المقارنة مش معتمدة بسبب اختلاف أو نقص البيانات.' if not d['comparable'] else 'راجع نتائج الحالات وسياق القياس قبل اتخاذ قرار النشر.')+"""</p>
<section><input type="search" aria-label="بحث" placeholder="ابحث باسم الاختبار"><label><input type=checkbox> الحالات المحتاجة مراجعة فقط</label><output aria-live="polite"></output></section>
<article><table><thead><tr><th>الاختبار</th><th>قبل</th><th>بعد</th><th>التغيّر</th></tr></thead><tbody>"""+table+"""</tbody></table></article>
<p>بصمة المشروع بعد التعديل<br><code>"""+d['snapshots'][1]+"""</code></p>
<script>const [q,b]=document.querySelectorAll('input');function filter(){let n=0;for(const r of document.querySelectorAll('tbody tr')){r.hidden=(b.checked&&r.className==='ok')||!r.cells[0].textContent.toLowerCase().includes(q.value.trim().toLowerCase());if(!r.hidden)n++}document.querySelector('output').value=n+' نتيجة'}q.oninput=b.onchange=filter;filter()</script></html>"""

def main(argv):
    p=argparse.ArgumentParser(prog='verity delta')
    subs=p.add_subparsers(dest='op',required=True)
    for op in ('start','stamp','compare'):
        s=subs.add_parser(op)
        s.add_argument('project',type=Path)
        if op=='stamp':
            s.add_argument('folder',type=Path)
            for flag in ('snapshot','environment','workload'):s.add_argument('--'+flag,required=True)
        if op=='compare':
            for k in ('before','after'):s.add_argument(k,type=Path)
            s.add_argument('--html',type=Path)
            s.add_argument('--max-ms',type=float,default=500)
            s.add_argument('--tolerance',type=float,default=5)
            s.add_argument('--min-samples',type=int,default=100)
            for flag in ('perf','ux'):s.add_argument('--require-'+flag,action='store_true')
    a=p.parse_args(argv)
    try:
        if a.op=='start':result=dict(snapshot=fingerprint(a.project))
        elif a.op=='stamp':result=stamp(a.project,a.folder,a.snapshot,a.environment,a.workload)
        else:
            result=compare(a.before,a.after,a.project,a.max_ms,a.tolerance,a.min_samples,a.require_perf,a.require_ux)
            if a.html:
                need(not a.html.resolve().is_relative_to(a.project.resolve()),'Save report outside project')
                save(a.html,render(result))
        print(json.dumps(result,indent=2,ensure_ascii=False))
        return 2 if result.get('blockers') else 0
    except (OSError,ValueError,KeyError,TypeError,AttributeError,ParseError,OverflowError,RecursionError) as e:
        print(json.dumps(dict(status='INPUT_ERROR',error=str(e)[:180])))
        return 3
