"""Bounded local transaction demo, external metrics review and staging smoke checks."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import math
from pathlib import Path
import sqlite3
import tempfile
import time
from urllib.parse import urlsplit
from .guard import unique

def number(v):
    if type(v) not in (float,int) or not math.isfinite(v) or v<0:
        raise ValueError('Invalid metric')
    return v

def summary(source,count,errors,p95,**extra):
    if type(count)!=int or count<=0 or type(errors)!=int or not 0<=errors<=count:
        raise ValueError('Invalid counts')
    return dict(source=source,samples=count,errors=errors,p95_ms=round(number(p95),3),**extra)

def import_summary(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>8_000_000:
        raise ValueError('Expected summary JSON')
    doc=json.loads(path.read_text(encoding='utf-8-sig'),object_pairs_hook=unique)
    if 'metrics' not in doc:
        return summary('team-json',doc['samples'],doc['errors'],doc['p95_ms'])
    def metric(k):
        item=doc['metrics'][k]
        return item.get('values',item)
    count=metric('http_reqs')['count']
    error=metric('http_req_failed')
    rate=number(error.get('rate',error.get('value')))
    if rate>1 or type(count)!=int or abs(rate*count-round(rate*count))>0.001:
        raise ValueError('Inconsistent rate')
    return summary('team-k6',count,round(rate*count),metric('http_req_duration')['p(95)'])

def measure(fn,n,workers,source):
    def timed(i):
        start=time.perf_counter()
        try:
            success=fn(i)
        except (OSError,sqlite3.Error,http.client.HTTPException):
            success=False
        return (time.perf_counter()-start)*1000,success
    start=time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as executor:
        rows=list(executor.map(timed,range(n)))
    elapsed=time.perf_counter()-start
    times=sorted(t for t,_ in rows)
    pct=lambda q:times[math.ceil(n*q)-1]
    return summary(source,n,sum(not ok for _,ok in rows),pct(.95),p50_ms=round(pct(.5),3),
                   p99_ms=round(pct(.99),3),workers=workers,per_second=round(n/elapsed,2))

def checkout(db,key,qty=1):
    if type(qty)!=int or not 1<=qty<=10:
        return False
    con=sqlite3.connect(db,timeout=4)
    try:
        with con:
            con.execute('BEGIN IMMEDIATE')
            old=con.execute('SELECT qty FROM orders WHERE token=?',(key,)).fetchone()
            if old:
                return old[0]==qty
            if not con.execute('UPDATE inventory SET stock=stock-? WHERE stock>=?',(qty,qty)).rowcount:
                return False
            con.execute('INSERT INTO orders VALUES(?,?,?)',(key,qty,qty*8900))
            return True
    finally:
        con.close()

def seed(path,stock):
    con=sqlite3.connect(path)
    con.executescript('PRAGMA journal_mode=WAL; CREATE TABLE inventory(stock INTEGER); CREATE TABLE orders(token TEXT PRIMARY KEY,qty INTEGER,total INTEGER);')
    con.execute('INSERT INTO inventory VALUES(?)',(stock,))
    con.commit()
    con.close()

def demo(workers):
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/'demo.sqlite'
        seed(path,100)
        result=measure(lambda i:checkout(path,str(i%100)),200,workers,'local-sqlite-demo')
        con=sqlite3.connect(path)
        result['orders'],result['total_minor_units']=con.execute('SELECT count(*),sum(total) FROM orders').fetchone()
        result['stock']=con.execute('SELECT stock FROM inventory').fetchone()[0]
        con.close()
        result['consistent']=(result['orders'],result['total_minor_units'],result['stock'])==(100,890000,0)
        return result

def staging(url,approved):
    u=urlsplit(url)
    if not approved or u.scheme!='https' or not u.hostname or u.username is not None or u.query or u.fragment or u.port not in (None,443):
        raise ValueError('Expected an authorized HTTPS staging page without credentials or query')
    def fetch(_):
        c=http.client.HTTPSConnection(u.hostname,timeout=5)
        try:
            c.request('GET',u.path or '/',headers={'User-Agent':'Verity-Staging-Smoke/1','Connection':'close'})
            r=c.getresponse()
            return r.status==200 and 0<len(r.read(1048577))<=1048576
        finally:
            c.close()
    return measure(fetch,12,2,'staging-read-only-smoke')

def main(argv):
    p=argparse.ArgumentParser(prog='verity perf')
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--demo',action='store_true')
    mode.add_argument('--summary')
    mode.add_argument('--staging')
    p.add_argument('--authorized-staging',action='store_true')
    p.add_argument('--workers',choices=[1,2,4,8],type=int,default=4)
    p.add_argument('--max-p95-ms',type=float)
    a=p.parse_args(argv)
    try:
        if a.demo:
            r=demo(a.workers)
        elif a.summary:
            r=import_summary(a.summary)
        else:
            r=staging(a.staging,a.authorized_staging)
        if a.max_p95_ms is not None:
            r['budget_ms']=number(a.max_p95_ms)
        failed=bool(r['errors'] or not r.get('consistent',True) or (a.max_p95_ms is not None and r['p95_ms']>a.max_p95_ms))
        r['status']='FAILED' if failed else 'MEASURED' if a.max_p95_ms is None else 'WITHIN_BUDGET'
        print(json.dumps(r,indent=2))
        return int(failed)
    except (OSError,ValueError,KeyError,AttributeError,TypeError,OverflowError,RecursionError,sqlite3.Error):
        print('{"status":"INPUT_ERROR"}')
        return 3
