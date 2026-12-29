"""Offline design starters and review matrix for host agents."""
import json
from pathlib import Path
from .arena import need,doc

styles={
 'store':('#191919','#f6f6f4','#56f42a','#191919','Cairo, Inter, sans-serif','8px',
 '''<small>سوق رقمي / تجربة دفع محلية</small><h1>اختار رصيدك</h1><form><fieldset><legend>قيمة البطاقة بالجنيه</legend>
 <label><input name="amount" type="radio" value="100" checked> ١٠٠</label>
 <label><input name="amount" type="radio" value="250"> ٢٥٠</label>
 <label><input name="amount" type="radio" value="500"> ٥٠٠</label></fieldset>
 <button>راجع الإجمالي</button></form>''',"e=> 'الإجمالي '+new FormData(e.target).get('amount')+' جنيه · معاينة فقط، مفيش خصم'"),
 'ops':('#f2f4f7','#172336','#173e85','#ffffff','system-ui, sans-serif','3px',
 '''<small>العمليات / وردية الصباح</small><h1>قائمة الشحن</h1><label>ابحث برقم الطلب <input id="q" type="search" placeholder="102"></label>
 <table><thead><tr><th>الطلب</th><th>الحالة</th><th>الوجهة</th></tr></thead>
 <tbody><tr><td>102</td><td>جاهز</td><td>الإسكندرية</td></tr><tr><td>107</td><td>قيد التجهيز</td><td>المنصورة</td></tr></tbody></table>''',None),
 'journal':('#f8f1df','#27231d','#8c351d','#fffaf1','Georgia, serif','0px',
 '''<small>دفاتر الساحل / العدد ٠٣</small><article><h1>المدينة التي تصحو مع البحر</h1><p>قبل أن تفتح المكتبات أبوابها، يترك بائع الجرائد عدد الصباح فوق مقعد خشبي عند المحطة.</p>
 <details><summary>كمّل القراءة</summary><p>من هنا يبدأ مسارنا على الرصيف، من أول صفّ للبيوت حتى آخر قارب صيد.</p></details></article>''',None),
 'booking':('#ecf6f0','#10352e','#125a4e','#ffffff','system-ui, sans-serif','24px',
 '''<small>ورشة الطباعة / الخميس</small><h1>معاد يناسبك</h1><form><label>اختار وقت الورشة <select name="slot" required><option value="">المواعيد المتاحة</option><option>١٠ صباحًا</option><option>٤ عصرًا</option></select></label><button>اعرض الموعد</button></form>''',"e=>'الخميس، '+new FormData(e.target).get('slot')+' · لم يُسجّل حجز'")}
css="""
*{box-sizing:border-box}body{background:var(--paper);color:var(--ink);font:1.125rem/1.75 var(--font);margin:0}
main{max-width:58rem;margin:auto;padding:clamp(1rem,6vw,5rem)}small{display:block;border-block-start:3px solid;padding-block:1rem}
h1{line-height:1.3;font-size:clamp(2rem,7vw,5rem);margin-block:1em .6em}
button,input,select,summary,label{font:inherit;accent-color:var(--action);cursor:pointer;max-width:100%}
button,select,input[type=search]{padding:.6rem 1rem;min-height:48px;border:1px solid;border-radius:var(--radius)}
button{background:var(--action);color:var(--on-action);border:none;font-weight:bold}
fieldset{border:0;padding:0}label{display:inline-block;padding:.65rem}form{display:flex;align-items:end;gap:1rem;flex-wrap:wrap}
:focus-visible{outline:3px solid var(--ink);outline-offset:5px}output{display:block;margin-block:1.4rem}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}td,th{border-block-end:1px solid;padding:.8rem .15rem;text-align:start;overflow-wrap:anywhere}
article{max-width:34em;font-size:1.3rem}article p{border-inline-start:2px solid;padding-inline-start:1em}
@media(max-width:36rem){table{font-size:.94rem}button{width:100%}}
@media(prefers-reduced-motion:no-preference){button{transition:transform var(--speed)}button:active{transform:scale(.97)}details[open] p,output:not(:empty){animation:arrive var(--speed) ease-out}@keyframes arrive{from{opacity:0;transform:translateY(6px)}}}
"""
def luminance(color):
    rgb=[int(color[i:i+2],16)/255 for i in (1,3,5)]
    return sum(w*(x/12.92 if x<=.04045 else ((x+.055)/1.055)**2.4) for w,x in zip((.2126,.7152,.0722),rgb))
def ratio(a,b):
    x,y=sorted(map(luminance,(a,b)))
    return (y+.05)/(x+.05)
def export(style,out):
    bg,ink,action,label,font,radius,body,handler=styles[style]
    tokens=dict(paper=bg,ink=ink,action=action,font=font,radius=radius,speed='180ms',**{'on-action':label})
    contrast=[ratio(bg,ink),ratio(action,label)]
    need(min(contrast)>=4.5,'Insufficient base contrast')
    js=''
    if handler:
        js="document.querySelector('form').onsubmit=e=>{e.preventDefault();document.querySelector('output').textContent=("+handler+")(e)}"
    if style=='ops':
        js="""document.querySelector('#q').oninput=e=>{let n=0;for(const row of document.querySelectorAll('tbody tr')){row.hidden=!row.cells[0].textContent.includes(e.target.value.trim());if(!row.hidden)n++}document.querySelector('output').textContent=n?'عدد النتائج '+n:'مفيش طلب بالرقم ده'}"""
    out.mkdir(parents=True,exist_ok=False)
    (out/'tokens.json').write_text(json.dumps(tokens,indent=2),encoding='utf8')
    (out/'theme.css').write_text(':root{'+''.join('--'+k+':'+v+';' for k,v in tokens.items())+'}'+css,encoding='utf8')
    (out/'index.html').write_text(f'<!doctype html><html dir="rtl" lang="ar"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Verity · {style}</title><link rel="stylesheet" href="theme.css"><main>{body}<output aria-live="polite"></output></main><script>{js}</script></html>',encoding='utf8')
    matrix=[dict(width=w,locale=l,check=c,result='untested',evidence='') for w in (360,768,1440) for l in ('ar','en') for c in ('primary-flow','keyboard-focus','overflow','failure-retry','reduced-motion','long-content')]
    (out/'review.json').write_text(json.dumps(matrix,indent=2),encoding='utf8')
    return dict(output=str(out),contrast=contrast,checks=len(matrix))
def review(path):
    rows=doc(path)
    expected={(w,l,c) for w in (360,768,1440) for l in ('ar','en') for c in ('primary-flow','keyboard-focus','overflow','failure-retry','reduced-motion','long-content')}
    need(isinstance(rows,list) and len(rows)==len(expected),'Incomplete matrix')
    gaps=[]
    for r in rows:
        key=(r['width'],r['locale'],r['check'])
        need(key in expected and r['result'] in ('passed','failed','blocked','untested'),'Invalid or duplicate check')
        expected.remove(key)
        f=path.parent/r['evidence']
        if r['result']!='passed' or not (f.resolve().is_relative_to(path.parent.resolve()) and f.is_file() and not f.is_symlink() and f.stat().st_size and f.resolve()!=path.resolve()):
            gaps.append(key)
    return dict(status='INCOMPLETE' if gaps else 'RECORDS_PRESENT',skipped=gaps)
