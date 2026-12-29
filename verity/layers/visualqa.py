"""Optional UI evidence helpers. Only trusted self-contained HTML fixtures."""
import shutil,math
from .arena import need,save

def compare(a,b,out):
    from PIL import Image,ImageChops
    with Image.open(a) as first, Image.open(b) as second:
        need(first.size==second.size,'Capture at matching sizes')
        w,h=first.size
        need(w*h<=12000000,'Use images up to 12 MP')
        diff=ImageChops.difference(first.convert('RGBA'),second.convert('RGBA'))
        r,g,blue,alpha=diff.split()
        peak=ImageChops.lighter(ImageChops.lighter(r,g),ImageChops.lighter(blue,alpha))
        changed=sum(peak.histogram()[13:])
        grid=[]
        for y in range(0,h,64):
            for x in range(0,w,64):
                tile=peak.crop((x,y,min(x+64,w),min(y+64,h)))
                ratio=sum(tile.histogram()[13:])/(tile.width*tile.height)
                grid.append(f'<span title="x={x} y={y} · {ratio:.1%}" style="background:rgba(255,111,55,{ratio**.45})"></span>')
        html=f"""<!doctype html><meta charset=utf-8><title>Visual comparison</title>
        <style>body{{background:#132028;color:white;font:18px system-ui;margin:5%}}main{{display:grid;grid-template-columns:repeat({math.ceil(w/64)},1fr);max-width:900px}}span{{aspect-ratio:1;outline:1px solid #ffffff16}}</style>
        <h1>{changed/(w*h):.2%} changed</h1><p>{w} × {h} px · 64 px tiles · RGBA delta &gt; 12</p><main>{''.join(grid)}</main>"""
        save(out,html)
        return dict(status='REVIEW' if changed else 'MATCH',pixels=w*h,changed=changed,bounds=peak.point(lambda n:255 if n>12 else 0).getbbox())

def capture(file,out,trusted):
    need(trusted and file.is_file() and not file.is_symlink() and file.suffix.lower() in ('.htm','.html'),'Requires --trusted-local and standalone HTML')
    from playwright.sync_api import sync_playwright
    text=file.read_text(encoding='utf-8-sig')
    need(not out.exists(),'Choose a new output path')
    rows=[]
    with sync_playwright() as pw:
        try:
            browser=pw.chromium.launch(chromium_sandbox=True)
        except Exception:
            system=shutil.which('chromium') or shutil.which('google-chrome')
            need(system,'Install Playwright Chromium with sandbox support')
            try:
                browser=pw.chromium.launch(executable_path=system,chromium_sandbox=True)
            except Exception as exc:
                raise ValueError('Chromium unavailable. Install Playwright Chromium and verify sandbox support.') from exc
        try:
            out.mkdir(parents=True,exist_ok=False)
            for w,h in [(390,844),(768,1024),(1440,960)]:
                for mode in ('no-preference','reduce'):
                    ctx=browser.new_context(viewport={'width':w,'height':h},reduced_motion=mode,offline=True,service_workers='block',accept_downloads=False)
                    ctx.route('**/*',lambda route:route.abort())
                    page=ctx.new_page()
                    errors=[]
                    page.on('pageerror',lambda _:errors.append(True))
                    page.set_default_timeout(8000)
                    page.set_content(text)
                    stats=page.evaluate("""async () => {
                        const frames=[];
                        for(let i=0;i<25;i++) frames.push(await new Promise(requestAnimationFrame));
                        const ms=frames.slice(1).map((x,i)=>x-frames[i]).sort((a,b)=>a-b);
                        const all=s=>[...document.querySelectorAll(s)];
                        return {overflow:document.documentElement.scrollWidth>innerWidth,
                          missingAlt:all('img:not([alt])').length,
                          unnamedButtons:all('button').filter(x=>!x.innerText.trim()&&!x.getAttribute('aria-label')&&!x.getAttribute('aria-labelledby')).length,
                          activeAnimations:document.getAnimations().filter(x=>x.playState==='running').length,
                          frameP95ms:ms[Math.ceil(.95*ms.length)-1],
                          palette:[...new Set(all('body,body *').slice(0,500).map(e=>getComputedStyle(e).color))].slice(0,20),
                          typography:[...new Set(all('body,body *').slice(0,500).map(e=>getComputedStyle(e).fontFamily))].slice(0,12)}
                    }""")
                    name=f'{w}-{mode}.png'
                    page.screenshot(path=str(out/name))
                    rows.append(dict(width=w,height=h,motion=mode,errors=len(errors),file=name,**stats))
                    ctx.close()
        finally:
            browser.close()
    result=dict(status='REVIEW',captures=rows)
    save(out/'observations.json',result)
    return result
