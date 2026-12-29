"""Compile project-specific work orders and acceptance criteria."""
from . import atlas
import re
from urllib.parse import urlsplit
from pathlib import Path
import json

CATALOG = {
'paymob':('Paymob','developers.paymob.com/','Check the regional merchant integration and enabled methods.'),
'fawry':('FawryPay','developer.fawrystaging.com/public/docs/express-checkout/checkout-integration-overview','Handle reference expiry and delayed confirmation for applicable methods.'),
'kashier':('Kashier','developers.kashier.io/','Confirm merchant environment and hosted flow.'),
'paytabs':('PayTabs','docs.paytabs.com/','Check profile, region and transaction type.'),
'stripe':('Stripe','docs.stripe.com/payments','Select Checkout or the existing integration and cover authentication challenges.'),
'paypal':('PayPal','developer.paypal.com/docs/checkout/','Distinguish payer approval from completed capture.'),
'binance':('Binance Pay','developers.binance.com/docs/binance-pay/introduction','Merchant checkout only. Confirm eligibility, supported asset precision, settlement and quote expiry. No trading, custody, wallet keys or withdrawals.'),
'adyen':('Adyen','docs.adyen.com/online-payments/','Confirm merchant account, capture policy and asynchronous result.'),
'checkout':('Checkout.com','www.checkout.com/docs','Confirm processing channel and capture settings.'),
'square':('Square','developer.squareup.com/docs/payments-api/overview','Check location, environment and payment completion.'),
'mollie':('Mollie','docs.mollie.com/','Reconcile asynchronous method status.'),
'razorpay':('Razorpay','razorpay.com/docs/payments/','Confirm order binding and capture policy.'),
'paystack':('Paystack','paystack.com/docs/payments/accept-payments/','Verify transaction reference and currency.'),
'flutterwave':('Flutterwave','developer.flutterwave.com/','Check account region, method and final settlement.'),
'dlocal':('dLocal','docs.dlocal.com/','Confirm country-specific method requirements.'),
'mercadopago':('Mercado Pago','www.mercadopago.com/developers/en','Check local account and checkout product.'),
'paddle':('Paddle','developer.paddle.com/','Review merchant-of-record responsibilities and subscription lifecycle.'),
'applepay':('Apple Pay','developer.apple.com/apple-pay/','Wallet. Verify supported processing partner, merchant validation and fallback.'),
'googlepay':('Google Pay','developers.google.com/pay/api/web/overview','Wallet. Verify tokenization partner, supported devices and fallback.')}
PROFILES={
'web':('public','Build the main visitor journey and conversion path.'),
'shop':('public server admin','Model stock, pricing, guest and member carts, checkout, fulfillment, receipts and returns.'),
'saas':('web server admin','Model workspaces, invitations, tenant isolation, usage limits and entitlement changes.'),
'marketplace':('public server admin','Separate buyer, vendor and operator ownership. Cover split orders, disputes and refund allocation.'),
'booking':('public server admin','Implement time zones, concurrent seat holds, expiry, cancellation and rescheduling.'),
'content':('public server admin','Implement editorial revisions, preview, scheduled publishing and accessible content.'),
'admin':('web server admin','Optimize operational queues and batch work. Do not add a public marketing site.'),
'api':('server','Prioritize contract compatibility, client examples and operational behavior.'),
'mobile':('native','Implement platform navigation, lifecycle, offline recovery, accessibility and store constraints.'),
'desktop':('native','Implement keyboard commands, window resizing, durable local data and update recovery.'),
'cli':('terminal','Design discoverable commands, exit codes, piping, dry-run and noninteractive errors.'),
'library':('library','Define the public surface, compatibility, packaging, examples and consumer integration.'),
'worker':('worker','Define delivery semantics, replay, queues, checkpointing and graceful shutdown.'),
'custom':('','Use the supplied brief to define primary surfaces, runtime and domain-specific acceptance tests.')}
SURFACES={'web','public','server','admin','native','terminal','library','worker'}
def detect(root):
    if (root/'artisan').exists():
        return 'web'
    if (root/'pubspec.yaml').exists() or (root/'android').is_dir() and (root/'ios').is_dir():
        return 'mobile'
    if any((root/f).is_file() for f in ('openapi.json','openapi.yaml','openapi.yml')):
        return 'api'
    if (root/'index.html').is_file() or (root/'package.json').is_file():
        return 'web'
    return 'custom'

def config(a,root):
    profile=detect(root) if a.profile=='auto' else a.profile
    surfaces=set(PROFILES[profile][0].split())
    surfaces.update(getattr(a,'surface',[]) or [])
    if profile=='web' and (root/'artisan').exists():
        surfaces.add('server')
    picks=list(dict.fromkeys(getattr(a,'pay',[]) or []))
    providers={}
    for key in picks:
        name,url,note=CATALOG[key]
        providers[key]=[name,'https://'+url,note]
    for entry in getattr(a,'gateway',[]) or []:
        key,_,url=entry.partition('=')
        u=urlsplit(url)
        if (not re.fullmatch('[a-z][a-z0-9-]{1,30}',key) or key in CATALOG or key in providers or
            u.scheme!='https' or not u.hostname or u.username is not None or u.query or u.fragment or any(c.isspace() for c in url)):
            raise ValueError('Use unique slug=https://official.docs/path for a custom provider')
        providers[key]=[key,url,'User-supplied reference. Independently validate publisher and documentation before use.']
    if providers:
        surfaces.add('server')
    brief=getattr(a,'brief',None)
    if brief:
        if Path(brief).stat().st_size>16000:
            raise ValueError('Brief too large')
        brief=Path(brief).read_text(encoding='utf-8-sig')
    return dict(profile=profile,surfaces=sorted(surfaces),providers=providers,brief=brief or '',version=3)

def compile_plan(c,old):
    p=c['profile']
    s=set(c['surfaces'])
    tasks={}
    cases={}
    def add(key,en,ar,body,tests,field='artifacts'):
        tasks[key]=(en,ar,body,field)
        cases[key]=tests.split()
    def keep(key,tests):
        en,ar,body,field=old[key]
        add(key,en,ar,body,tests,field)
    add('map','Product contract','متطلبات المنتج',PROFILES[p][1]+' Read existing conventions and the brief. Identify primary audience, core outcome, roles, data owners, exclusions and measurable goals. For greenfield work propose and implement the smallest coherent vertical slice. Use project-native tooling. Mark ambiguous requirements explicitly.','journeys roles scope')
    keep('architecture','boundaries capacity recovery')
    add('delivery','Working vertical slice','مسار تشغيل كامل','Implement one complete real workflow across applicable layers. Include setup, migrations, sanitized seed fixtures and a reproducible local start command as relevant. Replace unwired buttons and fake success states. Expand until the approved scope is covered.','setup happy_path failure_path')
    if 'server' in s:
        add('backend','Domain and persistence','الباك إند والبيانات','Implement domain rules, typed validation, data ownership, transactional writes, safe migrations, concurrency behavior and resilient background processing. Keep secrets outside source. Measure representative queries before indexing. Exercise forward migration and recovery on a disposable database.','invariants concurrent_writes data_recovery query_plan')
        add('api','API contracts','عقود الواجهات البرمجية','Implement the service boundary in the existing protocol. Maintain OpenAPI for HTTP JSON or equivalent schema for the selected transport. Define permissions per operation, validation errors, pagination, retries, timeouts, version policy and trace identifiers. Test clients against the implementation with synthetic fixtures.','contract roles errors retry compatibility')
    if 'worker' in s:
        add('workers','Job processing','المهام الخلفية','Implement bounded concurrency, retries, replay-safe side effects, poison job handling, metrics, cancellation and clean shutdown.','replay retries shutdown')
    if 'terminal' in s or 'library' in s:
        add('developer','Developer interface','تجربة المطوّر','Package a minimal working example. Test a fresh consumer install, machine-readable errors, version compatibility and offline usage where applicable.','install example compatibility')
    ui=bool(s & {'public','web','admin','native'})
    if ui:
        add('design','Art direction','هوية بصرية خاصة','Study brand and audience. Sketch two distinct compositions around the primary action. Choose one with a written rationale. Implement a coherent type scale, grid, spacing rhythm, semantic colors and original or licensed imagery. Reject interchangeable hero slogans, decorative metrics and grids of identical cards unless required by the content. Prefer product-specific structures such as a catalog spread, editing canvas or operations queue. Preserve existing brand decisions.','directions tokens visual_comparison')
        add('frontend','Interface implementation','تنفيذ الواجهة','Build reusable components around content. Wire navigation, forms, validation, deep links and real service state. Implement loading, empty, partial, offline, error and retry states. Test narrow screens, large text, RTL and LTR where relevant. Keep native platform conventions for native apps.','navigation states responsive data_binding')
        add('motion','Motion choreography','الحركة والتفاعلات','Storyboard feedback, transitions and one signature interaction tied to product meaning. Implement interruption, focus return and reduced-motion equivalents. Prefer compositor-friendly properties, no scroll hijacking, no forced intro. Record interactions in normal and reduced modes, check layout stability and profile dropped frames. Adapt motion.css only if useful.','interaction interruption reduced_motion frame_trace')
        keep('copy','real_content errors localization')
        add('access','Inclusive interface','إتاحة الاستخدام','Test focus order and visibility, screen-reader names, contrast, text scaling, touch targets, error announcements and keyboard or platform equivalents. Fix actual barriers and retest.','focus names contrast scale')
    if 'public' in s:
        add('seo','Public pages','تهيئة الصفحات العامة','Implement unique metadata, canonical URLs, crawl policy and sharing previews. Keep private screens out of public indexes. Use structured data only for real visible records.','metadata index_policy sharing')
    if 'admin' in s:
        add('admin','Operations console','لوحة الإدارة','Build an operations-first workspace around the actual queue, status, ownership and exceptions. Implement server-backed search, pagination, saved filters, detail history, scoped exports, safe bulk preview, approval and audit trail. Enforce role and tenant rules on the server. Require recovery paths for partial failures. No invented statistics.','role_matrix queue bulk_preview audit recovery')
    if c['providers']:
        add('payments','Payment lifecycle','دورة الدفع','Build a provider-independent server payment boundary. Calculate totals on server with explicit precision and currency. Persist order, attempt and settlement separately. Use unique event identities, transactional fulfillment and reconciliation. Never mark paid from a browser redirect. Support pending, cancel, failure, timeout, duplicate and out-of-order events. Check partial refunds and aggregate refund limits or document unsupported operations. Do not store card data or credentials.','amounts duplicate_event late_event fulfillment refund reconciliation')
        for key,(name,url,note) in c['providers'].items():
            add('pay-'+key,name,'ربط '+name,f'Implement the selected {name} integration in the host project. Consult current official documentation at {url} and verify merchant country, product, currency and account eligibility before choosing the API. {note} Use an official library or documented hosted checkout. Follow provider-specific verification and authoritative status lookup. Connect the payment selector, server lifecycle, customer status and admin reconciliation where applicable. Use provider test mode only. Missing credentials, approval or unavailable test mode must be blocked. Do not substitute mock results for provider evidence.','eligibility implementation sandbox_success sandbox_cancel confirmation reconciliation')
    keep('code','format tests duplication')
    if ui:
        add('flows','User journey tests','اختبار الرحلات','Automate approved journeys on the actual platform using disposable accounts and test integrations. Exercise roles, state transitions, recovery, supported devices, slow connections and accessibility. Map every scoped screen to tests and publish untested cases.','coverage primary alternate recovery')
    add('cost','Performance and cost','الأداء والتكلفة','Measure applicable runtime, database, transfer or build costs. State assumptions and units. Compare before and after on the same dataset. Review dependency size, licensing and maintenance. Do not guess savings.','baseline comparison dependencies')
    if s & {'server','public','web','worker','native','admin'}:
        keep('local','baseline concurrency correctness')
    if s & {'server','public','web','admin'}:
        keep('stage','authorization limits recovery')
        keep('team','revision metrics comparison')
    add('release','Release engineering','جاهزية الإصدار','Implement reproducible CI checks, release notes, configuration reference, health signals, logging without sensitive fields, alert owners and rollback instructions. Exercise recovery on disposable artifacts. Report untested conditions. Never deploy automatically.','pipeline observability rollback documentation')
    atlas.extend(c,add)
    keep('review','diff acceptance residual_risk')
    if c.get('reference'):
        tasks={'reference':tasks.pop('reference'),**tasks}
    return tasks,cases

MOTION="""/* Optional, scoped building blocks. Override with project tokens. */
[data-cd-motion] {
  --cd-response: 140ms;
  --cd-transition: 260ms;
  --cd-ease: cubic-bezier(.2,.8,.2,1);
}
@media (prefers-reduced-motion: no-preference) {
  [data-cd-motion] [data-cd-press] {
    transition: transform var(--cd-response) var(--cd-ease);
  }
  [data-cd-motion] [data-cd-press]:active { transform: scale(.985); }
  [data-cd-motion] [data-cd-enter] {
    animation: cd-arrive var(--cd-transition) var(--cd-ease) backwards;
  }
  @keyframes cd-arrive {
    from { opacity: 0; transform: translateY(.4rem); }
    to { opacity: 1; transform: none; }
  }
}
"""
def pack(folder,config,tasks,cases):
    outlines=['# Engineering plan',config['profile'],'## Surfaces',', '.join(config['surfaces']) or 'Define with the owner']
    for key,(en,ar,body,field) in tasks.items():
        outlines.extend(['## '+ar+' / '+en,body]+['- [ ] '+v for v in cases[key]])
    (folder/'PLAN.md').write_text('\n\n'.join(outlines),encoding='utf8')
    if 'motion' in tasks:
        (folder/'motion.css').write_text(MOTION,encoding='utf8')
    (folder/'evidence').mkdir()
    (folder/'templates').mkdir()
    for key,t in tasks.items():
        template=dict(task=key,snapshot='',result='blocked',summary='',checks={x:'untested' for x in cases[key]})
        template[t[3]]=[]
        (folder/'templates'/(key+'.json')).write_text(json.dumps(template,indent=2),encoding='utf8')

def refs(values,folder,digest):
    out={}
    if not isinstance(values,list) or not 1<=len(values)<=10001:
        raise ValueError('Expected 1 to 10001 evidence filenames')
    base=folder/'evidence'
    if base.is_symlink():
        raise ValueError('Linked evidence directory refused')
    for name in values:
        if not isinstance(name,str) or not re.fullmatch('[a-zA-Z0-9_][a-zA-Z0-9._-]{0,150}',name):
            raise ValueError('Use simple filenames in workflow/evidence')
        out[name]=digest(base/name)
    return out

def dashboard(queue,snap,profile):
    from html import escape
    from collections import Counter
    totals=Counter(t['status'] for t in queue)
    done=totals['passed']
    rows=[]
    for i,t in enumerate(queue,1):
        criteria=' · '.join(escape(x.replace('_',' ')) for x in t['acceptance'])
        rows.append(f"""<tr><td>{i:02}</td><td><details><summary>{escape(t['name_ar'])} <bdi>{escape(t['name_en'])}</bdi></summary>
        <p dir="ltr">{escape(t['instruction'])}</p><small dir="ltr">{criteria}</small></details></td>
        <td class="{escape(t['status'])}">{escape(t['status'])}</td></tr>""")
    return f"""<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
<title>Verity / Engineering</title><style>
body{{max-width:1000px;padding:4vw;margin:auto;background:#131614;color:#ebf0ec;font:16px/1.6 system-ui}}
header{{color:#b2f880;letter-spacing:2px;font-size:14px}}h1{{font-size:clamp(25px,4vw,48px);line-height:1.2}}
progress{{width:100%;accent-color:#b2f880}}table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #38423c;text-align:start;padding:14px 6px;vertical-align:top}}
td:first-child,bdi,small{{color:#a4b5ab;font:13px/1.6 monospace}}bdi{{display:block}}summary{{cursor:pointer}}
td:last-child{{font:14px/1.6 monospace;color:#ffce85}}.passed{{color:#b2f880!important}}.failed,.blocked{{color:#ff9280!important}}
p,small{{overflow-wrap:anywhere}}details p{{max-width:65ch}}@media(prefers-reduced-motion:no-preference){{details[open] p{{animation:show .18s ease-out}}@keyframes show{{from{{opacity:.2;transform:translateY(3px)}}}}}}
</style><header dir="ltr">VERITY / {escape(profile.upper())}</header><h1>مراجعة التنفيذ</h1>
<b>اكتملت سجلات {done} من {len(queue)} مهمة</b><progress aria-label="المهام المكتملة" value="{done}" max="{len(queue)}"></progress>
<p>اضغط على اسم المهمة لعرض المطلوب. الحالات مبنية على السجلات المحلية، وتحتاج الأدلة لمراجعة مستقلة.</p>
<small>SHA-256 {snap}</small><table><thead><tr><th>#</th><th>المهمة</th><th>الحالة</th></tr></thead><tbody>{''.join(rows)}</tbody></table></html>"""
