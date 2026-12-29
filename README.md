# Verity — Proof-first security


أداة أمنية محلية بتمنع بدل ما تقترح: مفيش ثغرة «مؤكدة» غير باستغلال شغال ودليل على القرص، ومفيش إصلاح مقبول غير لما إعادة الهجوم تفشل.

A local security tool that blocks instead of suggesting: no finding is confirmed without a working exploit and evidence on disk, and no fix is accepted until the re-attack fails.

وكيل أمني بيشتغل لوحده على هدف لوكال: يقرا الكود، يحدد الثغرة، يبني استغلال، يشغّله فعلاً،
ويثبت النتيجة بدليل على القرص. وبعده وكيل دفاع بيصلّح الكود، والهجوم بيرجع من الأول.

An autonomous local security duel: a red team that reads code, builds exploits and actually
runs them; a blue team that patches the code; then the red team attacks everything again.
No claim is accepted without a working exploit and evidence on disk.

---

> **Note on the bundled labs:** `targets/` is not part of the published repository. It holds
> local test apps (and, during development, copies of real projects) - neither belongs in a
> public repo. Everything works on your own project: `python3 -m verity duel --target /path/to/project`.


## القواعد اللي الأداة مبنية عليها / The rules the tool is built on

1. **مفيش ادعاء من غير استغلال.** كل ثغرة «مؤكدة» لازم يكون فيه استغلال اشتغل فعلاً، ورد
   السيرفر، وملف دليل بـ sha256، ولقطة اتأكدنا إنها بتعرض نفس اللي بنقوله.
2. **مفيش «اتصلحت» من غير إعادة هجوم فاشلة.** المدافع يعدّل الكود، يعيد تشغيل الهدف، والمهاجم
   يرجع يضرب **ببايلود مختلف** عن اللي نجح قبل كده. لو نجح تاني، الترقيع فاشل ويتسجل كده.
3. **مفيش رقع.** المهاجم مالوش أي أداة كتابة على الهدف (HTTP + براوزر بس). المدافع بيعدّل
   ملفات التطبيق جوه نسخة الهدف، وممنوع يوسّع allowlist أو يعلّم حاجة «مقبولة».
4. **النطاق لوكال بس.** أي هدف مش على 127.0.0.0/8 بيترفض قبل ما أي بايت يتبعت (`scope.py`).
5. **أي حاجة مش متثبتة تتسجل «مشكوك فيها».** صفر ادعاءات من النوع «غالباً».

---

## الفريق / The team

| Component | File | What it does |
|---|---|---|
| Orchestrator | `verity/duel.py` | Runs rounds: red → chains → blue → red again, until a full sweep confirms nothing |
| Red (white-box) | `verity/red.py` | Reads source, 15 static rules, dependency + OSV lookup, builds and runs exploits |
| Red (black-box) | `verity/blackbox.py` | **Separate process**, gets only a URL. Crawls robots.txt, the JS bundle and `/api`, then attacks |
| Blue | `verity/blue.py` + `patches.py` | Real source patches, compile check, restart, re-attack with a different payload |
| Chains | `verity/chains.py` | Low-severity links that combine into a critical impact, proven end to end |
| Proof gate | `verity/verify.py` | Named, falsifiable checks; re-reads artifacts from disk |
| Evidence | `verity/evidence.py` | Every artifact stored with sha256 + index |
| Screenshots | `verity/shot.py` | Headless Chrome; a shot is kept only if the rendered DOM shows the claim |
| Report | `verity/report.py` | Bilingual (AR/EN) single-file HTML |

No MCP server anywhere: the agent calls its own tools in-process.

---

## تشغيل سريع / Quick start

```bash
python3 -m verity scan  --project targets/lab          # static pass, no target
python3 -m verity duel  --target targets/lab --rounds 2 # full red/blue duel
python3 -m verity blackbox --base-url http://127.0.0.1:8099 --run-dir /tmp/bb
python3 -m verity report --run-dir runs/duel-<id> --lang ar
```

اللغة الافتراضية للتقرير عربي (`--lang en` للإنجليزي). `--silent` بيمنع أي كلام على الكونسول،
و`--background` بيفصل العملية ويرجّع PID.

---

## الأمر الواحد / The one command

```bash
python3 -m verity duel --target /path/to/project
```

بيدوّر على الستاك لوحده (Python / Node / PHP-Laravel / Next)، يشغّل الهدف، يهاجم، يصلّح،
يراجع، ويطلع التقرير. التقرير في: `runs/duel-<timestamp>/report.html`

Point it at any local project: it detects the stack, starts the target itself, runs every
role, and writes `runs/duel-<timestamp>/report.html`.

### الحالة اللي بيقفل عليها / When it stops

اللوب مبيمشيش لحد ما «يتعب»: بيقف لما **المدير** يقول إن الشغل مستنفد - كل فيكتور متاح على
الهدف اتجرب، الفحص الأعمى اشتغل، والجولة الأخيرة مازودتش نتيجة جديدة. أي بند لسه مفتوح
بيتسجل مفتوح مع السبب، والتقرير بيقول «مستنفد» أو «لسه مفتوح» صريح.

### أداء الوكلاء / Agent performance

**المراقب (HR)** بيحاسب كل وكيل على سلوكه: تكرار نفس المحاولة في نفس الجولة، نتيجة مؤكدة من
غير دليل، أو نسبة أخطاء عالية = وزن أقل وملاحظة في جدول «أداء الوكلاء» جوه التقرير.

---

## المكتبة والطبقات / Skills library and layers

- **مكتبة سكيلز واحدة** جوه الأداة: `knowledge/skills-library/` — 162 سكيل منسوخ من 6 ريپوهات
  مفتوحة (MIT)، كل ملف فيه رابط مصدره ورخصته وآخر commit. الأقسام: أمن، دفع، بناء، أداء،
  جودة، تصميم، مراجعة، تخطيط، هندسة، وبوابات مراجعة.
  `python3 -m verity skills --section payment --search webhook`
- **طبقات V8 غير الأمنية** اتحطت جوه الأداة كطبقات تحت النواة: `verity/layers/`
  (delta, arena, design, visualqa, guard, performance).
  `python3 -m verity layers delta start ../app`
- **قاعدة التعارض:** قاعدة الإثبات بتكسب دايمًا. أي طبقة تقدر تقيس أو تصف أو تقارن،
  ومش مسموح لها ترفع حكم ثغرة. الحكم بيتحدد في `verify.py` بس.
- **الفرق عن باقي الأدوات:** كلها بتقترح (Comment). أداتنا بتمنع (Request changes)،
  والمنع مبني على إعادة اختبار مش على رأي. التفاصيل في `knowledge/skills-library/review-gates/README.md`.

---

## المخرجات / Outputs (per run)

```
runs/duel-<timestamp>/
  report.html            # التقرير النهائي، عربي/إنجليزي، لقطات مدمجة
  duel.json              # كل حاجة: الجولات، الثغرات، المحاولات، الأدلة
  attempts.jsonl         # سطر لكل محاولة: مين عملها، الجولة، النتيجة
  evidence/              # ملفات الدليل + اللقطات + الـDOM المرسوم
  evidence-index.json    # كل ملف بـ sha256
  target.log             # سجل السيرفر نفسه
  target/                # نسخة الهدف بعد الترقيع
```

---

## لاب التدريب / The lab

`targets/lab` تطبيق ويب صغير (stdlib + PyYAML 5.3.1) فيه ثغرات متعمدة على كل درجات الخطورة،
وسلسلتين:

- **تسريب سنة الميلاد + تثبيت جلسة + reset ضعيف → لوحة الأدمن** (ثلاث ثغرات منخفضة = حرجة).
- **XSS منعكس + كوكي بدون HttpOnly → سرقة جلسة**.

Plus published-CVE work: `pyyaml==5.3.1` is pinned on purpose, and the YAML import route is
exploited through CVE-2020-14343 with a real code-execution payload.

---

## الحدود / Honest limits

- Static rules are a small, readable set (15 rules), not a full dataflow engine.
- Exploit templates cover the classes the lab exercises; a target that needs a different
  exploitation technique will be reported as SUSPECTED, not confirmed.
- The heuristic brain is deterministic. `LLMBrain` is a pluggable adapter for an
  OpenAI-compatible endpoint, but the demo runs without any API key.
- The lab's dashboard prints its session id, which is how a screenshot can be tied to the
  session that produced it.