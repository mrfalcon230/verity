"""Compare evidence bundles, never execute submissions."""
from pathlib import Path
from xml.etree import ElementTree as ET
from html import escape
import argparse, hashlib, json, statistics, re
from .guard import unique,check
from .performance import import_summary,number

def need(v,msg):
    if not v:
        raise ValueError(msg)

def read(p):
    need(not p.is_symlink() and p.is_file() and 0<p.stat().st_size<=8_388_608,'Missing or invalid '+p.name)
    return p.read_bytes()

def doc(p):
    return json.loads(read(p).decode('utf-8-sig'),object_pairs_hook=unique)

def sha(p):
    return hashlib.sha256(read(p)).hexdigest()

def save(p,data):
    with p.open('x',encoding='utf8') as f:
        f.write(data if isinstance(data,str) else json.dumps(data,indent=2,ensure_ascii=False))

def fingerprint(project):
    inv=check(project)
    need(not any(x['code']=='inventory' for x in inv['issues']),'Partial inventory')
    return inv['snapshot']

def test_results(p):
    text=read(p).decode('utf-8-sig')
    need(not re.search(r'<!\s*(DOCTYPE|ENTITY)',text,re.I) and '\0' not in text,'Unsupported declaration')
    xml=ET.fromstring(text)
    tag=lambda e:e.tag.split('}')[-1]
    need(tag(xml) in ('testsuite','testsuites'),'Expected JUnit')
    rows={}
    for node in xml.iter():
        if tag(node)!='testcase':
            continue
        need(node.get('name','').strip(),'Missing case name')
        name=(node.get('classname','')+'.'+node.get('name','')).strip('.')
        need(name and name not in rows,'Missing or duplicate case name')
        flags={tag(x) for x in node.iter()}
        status=node.get('status','').lower()
        verdict=node.get('result','').lower()
        if flags & {'error','failure'} or status in ('failed','failure','error') or verdict in ('failed','failure','error'):
            rows[name]='failed'
        elif 'skipped' in flags or status not in ('','run','passed','success') or verdict not in ('','completed','passed','success'):
            rows[name]='skipped'
        else:
            rows[name]='passed'
    need(rows and int(xml.get('tests',len(rows)))==len(rows),'Invalid test count')
    for node in xml.iter():
        if tag(node) in ('testsuite','testsuites'):
            cases=[c for c in node.iter() if tag(c)=='testcase']
            need(int(node.get('tests',len(cases)))==len(cases),'Inconsistent suite size')
            for key,kind in [('failures','failure'),('errors','error'),('skipped','skipped')]:
                if key in node.attrib:
                    need(int(node.get(key))==sum(tag(child)==kind for child in node.iter()),'Inconsistent JUnit summary')
            need(0<=int(node.get('disabled','0'))<=sum(rows[(c.get('classname','')+'.'+c.get('name','')).strip('.')]=='skipped' for c in cases),'Unaccounted disabled tests')
    need(sum(tag(n) in ('failure','error') for n in xml.iter())==sum(any(tag(c) in ('error','failure') for c in n.iter()) for n in xml.iter() if tag(n)=='testcase'),'Unaccounted test error')
    return rows

def taskset(profile):
    return {'shop':['shop.cart','shop.amount','shop.duplicate','shop.receipt'],
            'api':['api.contract','api.validation','api.retry','api.pagination'],
            'web':['web.navigate','web.form','web.recovery','web.mobile']}[profile]

def init(out,profile,snapshot):
    out.mkdir(parents=True,exist_ok=False)
    save(out/'suite.json',dict(version=1,profile=profile,baseline=snapshot,
        environment='replace-me',workload='replace-me',cases=taskset(profile),samples=100,
        rubric=['maintainability','documentation']+([] if profile=='api' else ['layout','accessibility']),
        limits=dict(p95_ms=500,usd=20,seconds=3600,tokens=100000)))
    save(out/'run-template.json',dict(agent='',suite_sha256='',baseline=snapshot,revision='',environment='',workload='',usd=None,seconds=None,tokens=None))
    save(out/'review-template.json',dict(reviewer='',revision='',ratings={}))
    return dict(status='DRAFT',directory=str(out))

def suite(path):
    s=doc(path)
    need(s['version']==1 and re.fullmatch('[a-f0-9]{64}',s['baseline']),'Invalid suite')
    for key in ['environment','workload']:
        need(isinstance(s[key],str) and s[key].strip() not in ('','replace-me'),'Configure '+key)
    for key in ['cases','rubric']:
        values=s[key]
        need(isinstance(values,list) and values and all(isinstance(v,str) and v.strip() for v in values) and len(values)==len(set(values)),'Invalid '+key)
    need(type(s['samples'])==int and s['samples']>0,'Invalid sample count')
    need(set(s['limits'])=={'p95_ms','seconds','tokens','usd'} and all(number(x)>=0 for x in s['limits'].values()),'Invalid limits')
    return s

FILES=['run.json','review.json','tests.xml','perf.json','review.md']
def evaluate(path,folder,seal=False):
    s=suite(path)
    need(not folder.is_symlink() and folder.is_dir(),'Invalid submission directory')
    hashes={name:sha(folder/name) for name in FILES}
    if not seal:
        need(doc(folder/'receipt.json')==hashes,'Evidence changed or not sealed')
    r=doc(folder/'run.json')
    need(r['suite_sha256']==sha(path) and all(r[k]==s[k] for k in ('environment','workload','baseline')),'Suite, workload or baseline mismatch')
    need(re.fullmatch('[a-f0-9]{64}',r['revision']),'Invalid output snapshot')
    name=r['agent']
    need(isinstance(name,str) and 0<len(name.strip())<=100,'Invalid agent name')
    review=doc(folder/'review.json')
    need(review['revision']==r['revision'] and review['reviewer'].strip() and review['reviewer'].strip().casefold()!=name.strip().casefold(),'Review identity or revision mismatch')
    ratings=review['ratings']
    need(set(ratings)==set(s['rubric']) and all(type(v)==int and 0<=v<=5 for v in ratings.values()),'Review scores must be integers from 0 to 5')
    tests=test_results(folder/'tests.xml')
    need(set(tests)==set(s['cases']),'Test suite differs')
    perf=import_summary(folder/'perf.json')
    need(perf['samples']==s['samples'],'Sample count differs')
    need(type(r['tokens'])==int and number(r['seconds'])>0,'Invalid usage')
    metrics={k:number(r[k]) for k in ('usd','seconds','tokens')}
    metrics['p95_ms']=perf['p95_ms']
    over=[k for k,limit in s['limits'].items() if metrics[k]>limit]
    gaps=[k for k,v in tests.items() if v!='passed']
    result=dict(agent=name,revision=r['revision'],passed=len(tests)-len(gaps),total=len(tests),gaps=gaps,
                ratings=ratings,review_mean=round(statistics.mean(ratings.values()),2),errors=perf['errors'],
                exceeded=over,status='OUTSIDE_LIMITS' if over or gaps or perf['errors'] else 'MET',**metrics)
    need(hashes=={n:sha(folder/n) for n in FILES},'Evidence changed during read')
    if seal:
        save(folder/'receipt.json',hashes)
    return result

def compare(path,folders):
    need(len(folders)>=2,'Provide at least two submissions')
    rows=[evaluate(path,p) for p in folders]
    need(len({r['agent'].strip().casefold() for r in rows})==len(rows),'Use unique run labels')
    metrics=['p95_ms','usd','tokens','seconds']
    eligible=[r for r in rows if r['status']=='MET']
    for r in rows:
        r['frontier']=r in eligible and not any(
            all(x[m]<=r[m] for m in metrics) and x['review_mean']>=r['review_mean'] and
            (any(x[m]<r[m] for m in metrics) or x['review_mean']>r['review_mean']) for x in eligible)
    return dict(synthetic=suite(path)['environment']=='synthetic',suite=sha(path),rows=rows,eligible=len(eligible),limits=suite(path)['limits'])

def report(data,demo=False):
    demo=demo or data.get('synthetic',False)
    parts=[]
    for r in data['rows']:
        label=escape(r['agent'])
        pct=100*r['passed']/r['total']
        fields=[r['review_mean'],r['p95_ms'],r['seconds'],r['tokens'],r['usd'],r['errors']]
        details=' · '.join(escape(x) for x in r['gaps']+r['exceeded'])
        badges=' '.join(f'<span>{escape(k)} {v}/5</span>' for k,v in r['ratings'].items())
        parts.append(f"""<tr><td><b>{label}</b><br><small>{r['status']} {'◆' if r['frontier'] else ''}</small></td>
        <td>{r['passed']}/{r['total']}<div><i style="width:{pct}%"></i></div></td>"""+''.join(f'<td>{v}</td>' for v in fields)+f"""</tr><tr><td colspan="8">{badges} <em>{details}</em></td></tr>""")
    return f"""<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'"><title>Verity Arena</title>
<style>body{{margin:auto;max-width:1150px;background:#10151b;color:#edf3f7;padding:5vw;font:16px/1.7 system-ui}}header{{letter-spacing:3px;color:#88ecc9}}h1{{font-size:clamp(26px,4vw,52px);margin:14px 0}}section{{overflow:auto}}table{{width:100%;border-collapse:collapse;white-space:nowrap;text-align:left;font-variant-numeric:tabular-nums}}td,th{{padding:12px}}th,small,footer{{color:#a4b5c7}}tr:nth-child(even) td{{border-bottom:1px solid #334050;padding-top:0}}td div{{background:#374251;width:76px}}i{{height:4px;display:block;background:#88ecc9}}em,mark{{color:#ffbf77;background:none}}span{{padding-inline-end:18px;color:#acc2d3;font-size:13px}}footer{{overflow-wrap:anywhere}}</style>
<header dir="ltr">VERITY / ARENA</header><h1>مقارنة نتائج التنفيذ</h1>
<mark>{'بيانات تجريبية مصطنعة للتوضيح فقط' if demo else 'النتائج مبنية على أدلة مقدمة من الفريق'}</mark>
<p>استوفت {data['eligible']} من {len(parts)} مشاركات حدود الميزانية والأداء ونجحت في كل الاختبارات المسجلة.</p>
<section><table dir="ltr"><thead><tr><th>Run</th><th>Tests</th><th>Review / 5</th><th>p95 ms</th><th>Seconds</th><th>Tokens</th><th>USD</th><th>Errors</th></tr></thead><tbody>{''.join(parts)}</tbody></table></section>
<p>◆ تعني أن مفيش مشاركة مؤهلة تانية أفضل في مقياس واحد على الأقل ومساوية أو أفضل في كل المقاييس الباقية. تقييم المراجعة بشري، ووقت التنفيذ والتكلفة والاستهلاك أرقام مُبلّغ عنها.</p>
<footer dir="ltr">{escape(json.dumps(data['limits']))}<br>Suite SHA-256 · {data['suite']}</footer></html>"""

def demo(out):
    init(out,'shop','0'*64)
    path=out/'suite.json'
    s=doc(path)
    s.update(environment='synthetic',workload='fixture')
    path.write_text(json.dumps(s),encoding='utf8')
    dirs=[]
    for i,(price,ms,score) in enumerate([(7,240,5),(4,340,4),(2,550,3)],1):
        d=out/f'fixture-{i}'
        d.mkdir()
        dirs.append(d)
        save(d/'run.json',dict(agent=d.name,suite_sha256=sha(path),baseline=s['baseline'],environment=s['environment'],workload=s['workload'],revision=str(i)*64,usd=price,seconds=i*270,tokens=42000//i))
        save(d/'review.json',dict(reviewer='fixture-review',revision=str(i)*64,ratings=dict.fromkeys(s['rubric'],score)))
        save(d/'review.md','Synthetic ratings. No agent was evaluated.')
        save(d/'perf.json',dict(samples=100,errors=0,p95_ms=ms))
        save(d/'tests.xml','<testsuite>'+''.join('<testcase name="'+case+'">'+('<failure/>' if i==3 and case=='shop.cart' else '')+'</testcase>' for case in s['cases'])+'</testsuite>')
        evaluate(path,d,True)
    data=compare(path,dirs)
    save(out/'arena.html',report(data,True))
    save(out/'comparison.json',data)
    return dict(synthetic=True,report=str(out/'arena.html'))

def main(argv):
    parser=argparse.ArgumentParser(prog='verity arena')
    sub=parser.add_subparsers(dest='op',required=True)
    sub.add_parser('demo').add_argument('output',type=Path)
    p=sub.add_parser('init')
    p.add_argument('project',type=Path)
    p.add_argument('output',type=Path)
    p.add_argument('--profile',choices=['web','api','shop'],default='web')
    sub.add_parser('snapshot').add_argument('project',type=Path)
    sub.add_parser('id').add_argument('suite',type=Path)
    p=sub.add_parser('seal')
    p.add_argument('suite',type=Path)
    p.add_argument('folder',type=Path)
    p=sub.add_parser('compare')
    p.add_argument('suite',type=Path)
    p.add_argument('runs',nargs='+',type=Path)
    p.add_argument('--html',type=Path)
    a=parser.parse_args(argv)
    try:
        if a.op=='demo': data=demo(a.output)
        elif a.op=='snapshot': data=dict(snapshot=fingerprint(a.project))
        elif a.op=='init':
            need(not a.output.resolve().is_relative_to(a.project.resolve()),'Keep results outside project')
            data=init(a.output,a.profile,fingerprint(a.project))
        elif a.op=='id':
            suite(a.suite)
            data=dict(suite_sha256=sha(a.suite))
        elif a.op=='seal': data=evaluate(a.suite,a.folder,True)
        else:
            data=compare(a.suite,a.runs)
            if a.html: save(a.html,report(data))
        print(json.dumps(data,ensure_ascii=False,indent=2))
        return 0
    except (ValueError,KeyError,TypeError,AttributeError,OverflowError,RecursionError,OSError,ET.ParseError,RuntimeError) as ex:
        print(json.dumps(dict(status='INPUT_ERROR',error=str(ex)[:180])))
        return 3
