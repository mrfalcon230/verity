"""Read-only review of a static website export. No browser or network access."""
import argparse
import json
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
import re
from .guard import check

RULES={
'lang':('Set the page language.','حدّد لغة الصفحة.'),
'dir':('Verify reading direction on Arabic pages.','راجع اتجاه القراءة في الصفحة العربية.'),
'title':('Give this page a descriptive title.','اكتب عنوانًا يميّز الصفحة.'),
'shared_title':('Review pages that share the same title.','راجع الصفحات اللي لها نفس العنوان.'),
'viewport':('Review mobile viewport settings.','راجع إعدادات العرض على الموبايل.'),
'heading':('Review the main heading hierarchy.','راجع تسلسل العناوين والعنوان الرئيسي.'),
'generic':('Replace placeholder copy with a specific benefit or action.','استبدل الكلام العام بفائدة محددة أو خطوة واضحة.'),
'image':('Give the image alt text or mark it decorative.','حدّد وصف الصورة أو علّمها كعنصر زخرفي.'),
'field':('Check this field for an accessible name.','راجع وجود تسمية واضحة للحقل.'),
'dummy':('Verify this placeholder link actually performs an action.','تأكد من وظيفة الرابط المؤقت.'),
'colors':('Review repeated hard-coded colors against brand tokens.','راجع الألوان المكتوبة مباشرة وقارنها بألوان الهوية.'),
'partial':('Static inventory is incomplete.','جرد الملفات غير مكتمل.'),
'empty':('Supply an exported website containing HTML.','وفّر نسخة مصدّرة من الموقع فيها ملفات HTML.')}
COPY=re.compile(r'lorem ipsum|your (?:business|brand|company) here|unlock (?:your|the) (?:full )?potential|elevate your experience|مرحب[ًا]* بك في موقعنا|حلول مبتكرة لمستقبل أفضل',re.I)

class Document(HTMLParser):
    def __init__(self):
        super().__init__()
        self.items=[]
        self.tags=Counter()
        self.lang=self.direction=self.title=''
        self.mobile=False
        self.labels=set()
        self.fields=[]
        self.hidden=self.in_title=self.label=0
    def flag(self,key):
        self.items.append((key,self.getpos()[0]))
    def handle_starttag(self,tag,attributes):
        a={k:v or '' for k,v in attributes}
        if tag in ('script','style','template'):
            self.hidden+=1
        if self.hidden:
            return
        self.tags[tag]+=1
        if tag=='html':
            self.lang=a.get('lang','').lower().strip()
            self.direction=a.get('dir','').lower()
        if tag=='title':
            self.in_title+=1
        if tag=='meta' and a.get('name','').lower()=='viewport' and a.get('content'):
            self.mobile=True
        if tag=='a' and a.get('href') in ('','#'):
            self.flag('dummy')
        if tag=='img' and 'alt' not in a:
            self.flag('image')
        if tag=='label':
            self.label+=1
            if a.get('for'):
                self.labels.add(a['for'])
        if tag in ('input','select','textarea') and a.get('type','').lower() not in ('hidden','submit','button','reset','image'):
            if not self.label and not (a.get('aria-label') or a.get('aria-labelledby')):
                self.fields.append((a.get('id'),self.getpos()[0]))
    def handle_endtag(self,tag):
        if tag in ('script','style','template'):
            self.hidden=max(0,self.hidden-1)
        if self.hidden:
            return
        if tag=='title':
            self.in_title=max(0,self.in_title-1)
        if tag=='label':
            self.label=max(0,self.label-1)
    def handle_data(self,text):
        if not self.hidden:
            if self.in_title:
                self.title+=text
            if COPY.search(text):
                self.flag('generic')
    def finish(self):
        self.close()
        for key,condition in [('lang',not self.lang),('dir',self.lang.startswith('ar') and self.direction!='rtl'),
                              ('title',not self.title.strip()),('viewport',not self.mobile),('heading',self.tags['h1']!=1)]:
            if condition:
                self.items.append((key,1))
        for field,line in self.fields:
            if field not in self.labels:
                self.items.append(('field',line))

def inspect_export(root,lang='ar'):
    root=Path(root).resolve(strict=True)
    files={}
    inv=check(root,inventory=files)
    result=dict(status='REVIEW',snapshot=inv['snapshot'],pages=0,styles=0,notes=[],excluded=inv['excluded'])
    def flag(key,name='',line=1):
        result['notes'].append(dict(rule=key,file=name,line=line,message=RULES[key][lang=='ar']))
        if key in ('partial','empty'):
            result['status']='INCOMPLETE'
    if any(i['code']=='inventory' for i in inv['issues']):
        flag('partial')
    titles={}
    for name,(_,size) in sorted(files.items()):
        if not name.lower().endswith(('.html','.htm','.css')):
            continue
        p=root/name
        if size>2_000_000 or p.is_symlink() or not p.resolve().is_relative_to(root):
            flag('partial',name)
            continue
        try:
            text=p.read_text(encoding='utf-8-sig')
            if name.lower().endswith('.css'):
                result['styles']+=1
                values=Counter(re.findall(r'#[0-9a-fA-F]{3,8}\b',text.lower()))
                if any(count>=4 for count in values.values()):
                    flag('colors',name)
                continue
            page=Document()
            page.feed(text)
            page.finish()
            result['pages']+=1
            title=' '.join(page.title.casefold().split())
            if title and title in titles:
                flag('shared_title',name)
            titles[title]=name
            for key,line in page.items:
                flag(key,name,line)
        except (OSError,UnicodeError,ValueError,AssertionError):
            flag('partial',name)
    if not result['pages']:
        flag('empty')
    return result

def main(argv):
    p=argparse.ArgumentParser(prog='verity ux')
    p.add_argument('export')
    p.add_argument('--lang',choices=['ar','en'],default='ar')
    a=p.parse_args(argv)
    try:
        data=inspect_export(a.export,a.lang)
    except (ValueError,OSError,RuntimeError):
        print('{"status":"INPUT_ERROR"}')
        return 3
    print(json.dumps(data,ensure_ascii=False,indent=2))
    return 2 if data['status']=='INCOMPLETE' else 0
