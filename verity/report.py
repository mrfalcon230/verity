"""Bilingual report (Arabic / English) as a single self-contained HTML file."""
from __future__ import annotations

import base64
import html
import json
import os
from typing import Any

SEVERITY_COLORS = {
    "critical": "#e5484d", "high": "#f76808", "medium": "#f5c518",
    "low": "#7c8fa3", "info": "#6b7280",
}
VERDICT_LABEL = {
    "CONFIRMED": ("مؤكدة باستغلال", "Confirmed by exploit"),
    "PATCHED": ("اتصلحت واتأكد", "Patched and re-verified"),
    "SUSPECTED": ("مشكوك فيها", "Suspected"),
    "FAILED": ("فشل الاستغلال", "Exploit failed"),
    "PATCH_VERIFIED": ("إعادة الهجوم فشلت", "Re-attack failed"),
    "PATCH_FAILED": ("الترقيع ما وقفهاش", "Patch ineffective"),
    "ERROR": ("خطأ", "Error"),
}



# Every card carries the technical class, the plain-Egyptian meaning, who can
# abuse it, what the owner actually loses, and the fix - nothing is dropped for
# simplicity, the plain text sits *under* the technical detail.
KIND_INFO: dict[str, dict[str, str]] = {
    "sqli_login": {
        "cat": "SQL Injection / Auth Bypass",
        "what": "الاستعلام اللي بيسأل الداتابيز على المستخدم بيتبني بلصق اللي المستخدم كتبه، فبدل ما يدوّر على يوزر اسمه كذا، بيقرأ الكلام ده كأنه أوامر.",
        "who": "أي حد عنده متصفح، من غير يوزر ولا باسورد.",
        "loss": "يدخل على لوحة التحكم كأدمن، يقرأ كل بيانات العملاء، ويعدّل أو يمسح أي حاجة.",
    },
    "sqli_error": {
        "cat": "SQL Injection / Error Based",
        "what": "نفس المشكلة: نص المستخدم بيتحط جوّه استعلام SQL، بس هنا بيرجّع رسالة خطأ من الداتابيز فيها تفاصيل الجداول.",
        "who": "أي زائر عادي.",
        "loss": "خريطة كاملة لقاعدة البيانات تفتح له الطريق لسحب بيانات المستخدمين.",
    },
    "xss": {
        "cat": "Cross-Site Scripting / Reflected",
        "what": "الموقع بيرجّع اللي كتبه الزائر زي ما هو جوه الصفحة، فاللى بيكتب سكريبت بيشتغل في متصفح اللي بيفتح اللينك.",
        "who": "أي حد يبعت لينك ملغوم لموظف أو لعميل.",
        "loss": "سرقة جلسة الموظف، أو تنفيذ أوامر باسمه، أو تشويه صفحة الموقع للزوار.",
    },
    "traversal": {
        "cat": "Path Traversal / LFI",
        "what": "اسم الملف اللي بيجي من الرابط بيتفتح على السيرفر من غير ما يتقفل في فولدر معيّن، فتقدر تطلع بيه لفوق وتقرأ ملفات تانية.",
        "who": "أي زائر، بمسارات زي ../../.",
        "loss": "قراءة ملفات الإعدادات وفيها كلمات السر ومفاتيح الدفع، وأحيانًا تنفيذ كود.",
    },
    "cmdi": {
        "cat": "OS Command Injection",
        "what": "المدخل بيتحط جوّه أمر بيتنفّذ على نظام التشغيل، فالمهاجم بيقدر يضيف أوامر من عنده.",
        "who": "أي زائر بيوصل للنقطة دي.",
        "loss": "التحكم الكامل في السيرفر: قراءة، تعديل، مسح، وتثبيت برامج خبيثة.",
    },
    "idor": {
        "cat": "IDOR / Broken Object Level Authorization",
        "what": "الطلب بيتحدد برقم، والسيرفر بيرجّع اللي صاحب الرقم ده من غير ما يسأل: إنت صاحب الرقم ده ولا لأ.",
        "who": "أي عميل مسجّل، بغيّر رقم في الرابط.",
        "loss": "قراءة وتعديل طلبات وحسابات عملاء تانيين - تسريب بيانات شخصية وغرامات قانونية.",
    },
    "deser": {
        "cat": "Insecure Deserialization",
        "what": "البيانات الجاية من المستخدم بتتحوّل لكائن جوه البرنامج من غير تحقق، فالمهاجم يقدر يبني كائن يشتغل كود.",
        "who": "أي زائر يبعت الـ payload بنفسه.",
        "loss": "تنفيذ كود على السيرفر بنفس صلاحيات التطبيق.",
    },
    "info_leak": {
        "cat": "Information Disclosure",
        "what": "مسار أو ملف بيرجّع بيانات داخلية: أسامي جداول، إصدارات، مفاتيح، أو رسائل خطأ مفصّلة.",
        "who": "أي زائر بيعرف المسار.",
        "loss": "تسهيل الهجوم الجاي: المهاجم بيعرف إيه اللي ناقصه وإزاي يكمل.",
    },
    "weak_reset": {
        "cat": "Weak Password Reset",
        "what": "كود استرجاع الباسورد بيتولّد بطريقة متوقعة (أو بيتسرّب في الرد)، فأي حد يقدر يخمّنه ويعيّن باسورد جديد.",
        "who": "أي حد يعرف إيميل الضحية.",
        "loss": "الاستيلاء الكامل على حساب أي مستخدم، وأولهم الأدمن.",
    },
    "session_fixation": {
        "cat": "Session Fixation",
        "what": "السيرفر بيكمّل بنفس الـ session id اللي المهاجم حدده قبل تسجيل الدخول، فبعد ما الضحية تدخل يبقى معاه هو كمان جلسة صحيحة.",
        "who": "مهاجم يقدر يحط لينك فيه session id للضحية.",
        "loss": "دخول لحساب الضحية من غير ما يعرف الباسورد.",
    },
    "cookie_flags": {
        "cat": "Insecure Cookie Attributes",
        "what": "كوكي الجلسة بيتحط من غير HttpOnly أو SameSite، فالسكريبت في الصفحة يقدر يقراه.",
        "who": "أي حد ينفّذ سكريبت في صفحة الضحية (XSS).",
        "loss": "سحب جلسة الموظف واستخدامها من جهاز تاني.",
    },
    "price_tampering": {
        "cat": "Business Logic / Price Tampering",
        "what": "السيرفر بيثق في السعر أو الإجمالي اللي جاي من المتصفح بدل ما يحسبه بنفسه من الداتابيز.",
        "who": "أي عميل بيعدّل الطلب قبل ما يبعته.",
        "loss": "شراء بجنيه بدل ألف، وخسارة مباشرة في الإيراد مع كل طلب.",
    },
    "negative_qty": {
        "cat": "Business Logic / Negative Quantity",
        "what": "الكمية مش متحققة من إنها رقم موجب، فسالبة بتقلّل الإجمالي أو بتزوّد الرصيد.",
        "who": "أي عميل بيدفع أونلاين.",
        "loss": "فلوس بتخرج من حساب المتجر، أو مخزون بيتسجّل غلط.",
    },
    "no_rate_limit": {
        "cat": "Missing Rate Limiting / Brute Force",
        "what": "مفيش حد أقصى لمحاولات الدخول، فالبرنامج يقدر يجرّب كلمات سر بالملايين.",
        "who": "أي حد عنده سكريبت بسيط.",
        "loss": "كسر باسورد حساب ضعيف والدخول عليه، وأولهم الأدمن.",
    },
    "authz_matrix": {
        "cat": "Broken Function Level Authorization",
        "what": "دور المستخدم مش بيتشاف قبل تنفيذ العملية، فعميل عادي بيوصل لصلاحيات الأدمن.",
        "who": "أي مستخدم مسجّل بصلاحيات قليلة.",
        "loss": "تعديل وإدارة الموقع من غير صلاحية، وسحب بيانات إدارية.",
    },
    "chain_admin_takeover": {
        "cat": "Attack Chain / Admin Takeover",
        "what": "خطوتين أو أكتر اتربطوا ببعض: الأولى بتفتح الباب، والتانية بتوصل للتحكم الكامل.",
        "who": "مهاجم بيبدأ كزائر عادي.",
        "loss": "السيطرة الكاملة على الموقع وبياناته.",
    },
    "chain_session_theft": {
        "cat": "Attack Chain / Session Theft",
        "what": "ثغرة بتخلي المهاجم ينفّذ سكريبت، والتانية بتسمح له يقرا كوكي الجلسة بيه.",
        "who": "مهاجم بيبعت لينك لموظف.",
        "loss": "جلسة موظف حقيقي بصلاحياته الكاملة.",
    },
}

GENERIC_KIND = {
    "cat": "Security Finding",
    "what": "العيب ده اتأكد باستغلال حقيقي على الهدف.",
    "who": "أي حد يوصل للنقطة دي من غير صلاحية.",
    "loss": "بيانات أو وظائف المفروض تفضل محمية.",
}


def _kind_info(kind: str) -> dict[str, str]:
    return KIND_INFO.get(kind) or GENERIC_KIND


def _attempt_requests(run_dir: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    path = os.path.join(run_dir, "attempts.jsonl")
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            aid = row.get("attempt_id") or row.get("id")
            if aid:
                out[str(aid)] = row
    return out


def _evidence_text(run_dir: str, attempt_id: str, suffix: str, limit: int = 900) -> str:
    path = os.path.join(run_dir, "evidence", f"{attempt_id}-{suffix}")
    if not os.path.exists(path):
        return ""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def _fix_snippet(duel_log: dict[str, Any], kind: str, limit: int = 1400) -> str:
    from . import patches as patches_mod

    patch = patches_mod.PATCHES.get(kind)
    if patch is None:
        return ""
    chunks: list[str] = []
    for old_text, new_text in patch.edits:
        old_lines = old_text.splitlines()
        added = [ln for ln in new_text.splitlines() if ln.strip() and ln not in old_lines]
        if not added:
            continue
        chunks.append(new_text.strip("\n"))
    return "\n# ---\n".join(chunks)[:limit]


def _t(ar: str, en: str) -> str:
    return (f'<span data-ar="{html.escape(ar, quote=True)}" '
            f'data-en="{html.escape(en, quote=True)}"></span>')


def _img(path: str) -> str:
    if not path or not os.path.exists(path):
        return ""
    with open(path, "rb") as handle:
        data = base64.b64encode(handle.read()).decode()
    return f'<img class="shot" src="data:image/png;base64,{data}" alt="evidence">'


def _verdict_chip(verdict: str) -> str:
    ar, en = VERDICT_LABEL.get(verdict, (verdict, verdict))
    cls = {"CONFIRMED": "bad", "PATCH_FAILED": "bad", "ERROR": "bad",
           "PATCHED": "good", "PATCH_VERIFIED": "good", "FAILED": "good"}.get(verdict, "mid")
    return f'<span class="chip {cls}">{_t(ar, en)}</span>'


def _severity_chip(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "#888")
    labels = {"critical": ("حرجة", "critical"), "high": ("عالية", "high"),
              "medium": ("متوسطة", "medium"), "low": ("منخفضة", "low")}
    ar, en = labels.get(severity, (severity, severity))
    return (f'<span class="chip sev" style="border-color:{color};color:{color}">'
            f'{_t(ar, en)}</span>')


def render(duel_log: dict[str, Any], run_dir: str, lang: str = "ar") -> str:
    findings = duel_log.get("findings", {})
    attempts = duel_log.get("attempts", [])
    rounds = duel_log.get("rounds", [])
    advisories = duel_log.get("advisories", [])
    clean = duel_log.get("clean", False)

    confirmed = [f for f in findings.values() if f["verdict"] == "CONFIRMED"]
    patched = [f for f in findings.values() if f["verdict"] == "PATCHED"]
    suspected = [f for f in findings.values() if f["verdict"] == "SUSPECTED"]
    chain_findings = [f for f in findings.values() if f["kind"].startswith("chain_")]

    cards = [
        (len(confirmed), "ثغرة مؤكدة", "confirmed", "#e5484d"),
        (len(patched), "اتصلحت واتأكدت", "patched", "#30a46c"),
        (len(suspected), "مشكوك فيها", "suspected", "#f5c518"),
        (len(attempts), "محاولة مسجلة", "attempts", "#d4af37"),
        (len(chain_findings), "سلسلة هجوم", "chains", "#8b5cf6"),
    ]
    mgr = duel_log.get("manager") or {}
    mgr_html = ""
    if mgr and not mgr.get("error"):
        open_rows = "".join(
            f'<li><span class="mono">{html.escape(str(i.get("kind")))}</span> - '
            f'{html.escape(str(i.get("note", "")))}</li>' for i in mgr.get("open_items", []))
        state = ("مستنفد", "Exhausted") if mgr.get("exhausted") else ("لسه مفتوح", "Still open")
        mgr_html = f"""
  <div class="block">
    <div class="blabel">{_t("حالة اللوب", "Loop state")}: {_t(*state)}</div>
    <p>{html.escape(mgr.get("reason_ar", ""))}</p>
    {f'<div class="blabel">{_t("بنود مفتوحة", "Open items")}</div><ul class="checks">{open_rows}</ul>' if open_rows else ''}
  </div>"""

    hr_data = (duel_log.get("hr") or {}).get("agents") or {}
    hr_html = ""
    if hr_data:
        rows = "".join(
            f'<tr><td class="mono">{html.escape(name)}</td><td>{d.get("attempts", 0)}</td>'
            f'<td>{d.get("confirmed", 0)}</td><td>{d.get("errors", 0)}</td>'
            f'<td>{d.get("repeats", 0)}</td>'
            f'<td class="{"ok" if d.get("weight", 1) >= 0.8 else "no"}">{d.get("weight", 1)}</td>'
            f'<td class="dim">{html.escape("؛ ".join(d.get("flags", [])) or "-")}</td></tr>'
            for name, d in hr_data.items())
        hr_html = f"""
  <h2>{_t("أداء الوكلاء", "Agent performance")}</h2>
  <table class="ev"><tr><th>{_t("الوكيل", "agent")}</th><th>{_t("محاولات", "attempts")}</th>
  <th>{_t("مؤكدة", "confirmed")}</th><th>{_t("أخطاء", "errors")}</th>
  <th>{_t("تكرار", "repeats")}</th><th>{_t("الوزن", "weight")}</th>
  <th>{_t("ملاحظات", "flags")}</th></tr>{rows}</table>"""

    cards_html = "".join(
        f'<div class="card"><div class="num" style="color:{color}">{value}</div>'
        f'<div class="lbl">{_t(ar, en)}</div></div>'
        for value, ar, en, color in cards
    )

    requests = _attempt_requests(run_dir)
    findings_html = []
    for finding in sorted(confirmed + patched + suspected,
                          key=lambda f: (f["verdict"] != "CONFIRMED", f["severity"] != "critical")):
        shots = ""
        evidence_rows = []
        for ev in finding.get("evidence", []):
            name = html.escape(ev["name"])
            sha = (ev.get("sha256") or "")[:16]
            size = ev.get("bytes", 0)
            evidence_rows.append(
                f'<tr><td class="mono">{name}</td><td class="mono dim">{sha}</td>'
                f'<td class="dim">{size} B</td></tr>')
            if ev["name"].endswith(".png") and os.path.exists(ev["path"]):
                shots += _img(ev["path"])
        checks = "".join(
            f'<li class="{"ok" if c["passed"] else "no"}">'
            f'<span class="mono">{html.escape(c["name"])}</span> - {html.escape(c["detail"])}</li>'
            for c in finding.get("checks", []))
        kind = str(finding.get("kind", ""))
        info = _kind_info(kind)
        attempt = requests.get(str(finding.get("id", "")), {})
        request_line = str(attempt.get("request") or "")
        payload = attempt.get("payload") or ""
        response_text = _evidence_text(run_dir, str(finding.get("id", "")),
                                       f"{kind}-attack.txt")
        fix = _fix_snippet(duel_log, kind)
        source_location = finding.get("source_location") or finding.get("location", "")
        exchange = ""
        if request_line or response_text:
            exchange = f"""
          <div class="block">
            <div class="blabel">{_t("الطلب اللي اشتغل", "The request that worked")}</div>
            <pre class="mono">{html.escape(request_line or "-")}</pre>
            <div class="blabel">{_t("الرد اللي رجع", "The response that came back")}</div>
            <pre class="mono">{html.escape(response_text.strip()[:900] or "-")}</pre>
          </div>"""
        plain = f"""
          <div class="block plain">
            <div class="blabel">{_t("يعني إيه بالمصري", "In plain terms")}</div>
            <p>{html.escape(info["what"])}</p>
            <div class="blabel">{_t("مين يقدر يستغلها", "Who can abuse it")}</div>
            <p>{html.escape(info["who"])}</p>
            <div class="blabel">{_t("إيه اللي بيخسره صاحب الموقع", "What the owner loses")}</div>
            <p>{html.escape(info["loss"])}</p>
          </div>"""
        fix_block = ""
        if fix:
            fix_block = f"""
          <div class="block">
            <div class="blabel">{_t("الإصلاح اللي اتطبّق", "The fix that was applied")}</div>
            <pre class="mono fix">{html.escape(fix)}</pre>
          </div>"""
        findings_html.append(f"""
        <div class="finding">
          <div class="fhead">
            <div>{_severity_chip(finding["severity"])} {_verdict_chip(finding["verdict"])}</div>
            <h3>{_t(finding["title_ar"], finding["title_en"])}</h3>
            <div class="mono kind">{html.escape(kind)} / {html.escape(info["cat"])}</div>
            <div class="mono dim">{html.escape(str(source_location))}</div>
          </div>
          <p class="detail">{_t(finding.get("detail_ar", ""), finding.get("detail_en", ""))}</p>
          {exchange}
          {plain}
          {fix_block}
          <div class="blabel">{_t("إثبات الاستغلال خطوة بخطوة", "Exploit proof, step by step")}</div>
          <ul class="checks">{checks}</ul>
          {f'<table class="ev"><tr><th>{_t("الدليل", "Evidence")}</th><th>sha256</th><th>{_t("الحجم", "size")}</th></tr>{"".join(evidence_rows)}</table>' if evidence_rows else ''}
          {shots}
        </div>""")

    rounds_html = []
    for entry in rounds:
        red = entry.get("red", [])
        red_bits = []
        for item in red:
            agent = html.escape(str(item.get("agent", "")))
            confirmed_list = item.get("confirmed", []) or []
            red_bits.append(
                f'<div class="agent"><b class="mono">{agent}</b> - '
                f'{_t("خطط لـ", "planned")} {item.get("plan", item.get("attempts", 0))} '
                f'{_t("هجوم، أكد", "attacks, confirmed")}: '
                f'<span class="mono">{", ".join(html.escape(k) for k in confirmed_list) or "-"}</span></div>')
        blue = entry.get("blue") or {}
        blue_bits = ""
        if blue:
            ver = blue.get("verification", [])
            rows = "".join(
                f'<tr><td class="mono">{html.escape(str(v.get("kind")))}</td>'
                f'<td>{_verdict_chip(v.get("status", ""))}</td></tr>' for v in ver)
            blue_bits = (
                f'<div class="agent"><b class="mono">blue</b> - '
                f'{_t("عدّل", "edited")} {sum(1 for e in blue.get("edits", []) if e.get("complete"))}'
                f'/{len(blue.get("edits", []))} {_t("موضع", "spots")}, '
                f'{_t("ترجمة", "compile")}: {"OK" if blue.get("compiled") else "FAIL"}'
                + (f'<table class="ev"><tr><th>{_t("الهجوم بعد الترقيع", "re-attack")}</th><th>{_t("النتيجة", "result")}</th></tr>{rows}</table>' if rows else "")
                + "</div>")
        chains_bits = ""
        for chain in entry.get("chains", []):
            chains_bits += (
                f'<div class="agent"><b class="mono">{html.escape(chain["chain_id"])}</b> - '
                f'{_verdict_chip(chain["verdict"])} '
                f'<span class="mono dim">{" -> ".join(chain.get("links", []))}</span></div>')
        rounds_html.append(f"""
        <div class="round">
          <h3>{_t("الجولة", "Round")} {entry.get("round")}</h3>
          {''.join(red_bits)}
          {blue_bits}
          {chains_bits}
          <div class="dim small">{_t("بعد هذه الجولة، المؤكد", "confirmed after this round")}:
            <span class="mono">{", ".join(html.escape(k) for k in entry.get("confirmed_after_red", entry.get("confirmed", []))) or "-"}</span></div>
        </div>""")

    attempts_rows = "".join(
        f'<tr><td class="mono">{html.escape(str(a.get("attempt_id", "")))}</td>'
        f'<td class="mono">{html.escape(str(a.get("agent", "")))}</td>'
        f'<td class="dim">{a.get("round", "")}</td>'
        f'<td class="mono">{html.escape(str(a.get("kind", "")))}</td>'
        f'<td>{_verdict_chip(str(a.get("verdict", "")))}</td>'
        f'<td class="mono dim">{html.escape(str(a.get("request", a.get("status", ""))))[:90]}</td></tr>'
        for a in attempts
    )

    adv_rows = "".join(
        f'<tr><td class="mono">{html.escape(str(a.get("id", "")))}</td>'
        f'<td class="mono">{html.escape(str(a.get("package", "")))} {html.escape(str(a.get("version", "")))}</td>'
        f'<td>{html.escape(str(a.get("severity_label", "")))}</td>'
        f'<td class="dim">{html.escape(str(a.get("summary", ""))[:140])}</td>'
        f'<td class="mono">{html.escape(", ".join(a.get("cve", [])))}</td></tr>'
        for a in advisories
    )

    quality = duel_log.get("quality") or {}
    quality_rows = ""
    for key, label_ar, label_en in (
            ("dead_routes", "مسارات لميثود مش موجودة", "routes to missing methods"),
            ("crashy_inputs", "مدخلات بترجّع 500", "inputs that return 500"),
            ("stale_comments", "تعليقات قديمة/مضللة", "stale comments"),
            ("weak_config", "إعدادات ضعيفة", "weak configuration"),
            ("dead_files", "ملفات مش مستخدمة", "unreferenced files")):
        items = quality.get(key) or []
        sample = ""
        if items:
            first = items[0]
            sample = html.escape(str(first.get("uri") or first.get("file") or ""))[:70]
        quality_rows += (f'<tr><td>{_t(label_ar, label_en)}</td>'
                         f'<td class="mono">{len(items)}</td>'
                         f'<td class="mono dim">{sample}</td></tr>')
    quality_html = (f'<table><tr><th>{_t("النوع", "kind")}</th><th>{_t("العدد", "count")}</th>'
                    f'<th>{_t("مثال", "example")}</th></tr>{quality_rows}</table>'
                    if quality_rows else
                    f'<div class="note">{_t("مفيش تقرير جودة في التشغيل ده.", "No quality report in this run.")}</div>')

    review_rows = ""
    for entry in rounds:
        for review in entry.get("reviews", []):
            review_rows += (f'<tr><td class="mono">{html.escape(review["kind"])}</td>'
                            f'<td>{_verdict_chip("PATCHED" if review["verdict"] == "ACCEPTED" else "PATCH_FAILED")}</td>'
                            f'<td class="mono dim">{html.escape(review["diff"]["added_lines"][0][:60] if review["diff"]["added_lines"] else "")}</td></tr>')
    reviews_html = (f'<table><tr><th>{_t("الثغرة", "finding")}</th><th>{_t("حكم المراجع", "reviewer")}</th>'
                    f'<th>{_t("أول سطر اتضاف", "first added line")}</th></tr>{review_rows}</table>'
                    if review_rows else
                    f'<div class="note">{_t("مفيش ترقيع اتراجع في التشغيل ده.", "No patch was reviewed in this run.")}</div>')

    verdict_banner = (
        f'<div class="banner {"clean" if clean else "dirty"}">'
        f'{_t("نضيف: المهاجم جرّب كل المسارات وفشل", "Clean: the attacker exhausted every vector and failed") if clean else _t("لسه فيه ثغرة مؤكدة شغالة", "Still exploitable: at least one confirmed vector remains")}'
        f"</div>"
    )

    doc = f"""<!doctype html>
<html lang="{lang}" dir="{'rtl' if lang == 'ar' else 'ltr'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Verity V3 - {html.escape(duel_log.get('run_id', ''))}</title>
<style>
  :root {{ --bg:#0a0f1a; --panel:#111a2b; --panel2:#0e1626; --line:#1e2b42;
          --text:#e8eefc; --dim:#8fa3bf; --gold:#d4af37; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:linear-gradient(180deg,#070b13,#0a0f1a 40%,#070b13);
          color:var(--text); font-family:"Segoe UI",system-ui,-apple-system,"Noto Naskh Arabic",sans-serif; }}
  .wrap {{ max-width:1180px; margin:0 auto; padding:32px 22px 80px; }}
  header {{ display:flex; justify-content:space-between; align-items:flex-start; gap:16px;
            border-bottom:1px solid var(--line); padding-bottom:18px; }}
  h1 {{ margin:0; font-size:30px; letter-spacing:.5px; }}
  h1 span {{ color:var(--gold); }}
  .sub {{ color:var(--dim); font-size:13px; margin-top:6px; }}
  .toggle button {{ background:transparent; color:var(--text); border:1px solid var(--line);
        border-radius:8px; padding:6px 12px; cursor:pointer; font-size:13px; }}
  .toggle button:hover {{ border-color:var(--gold); color:var(--gold); }}
  .banner {{ margin:22px 0; padding:16px 20px; border-radius:12px; font-weight:600; font-size:16px; }}
  .banner.clean {{ background:rgba(48,163,108,.12); border:1px solid rgba(48,163,108,.5); color:#5ee0a0; }}
  .banner.dirty {{ background:rgba(229,72,77,.12); border:1px solid rgba(229,72,77,.5); color:#ff8a8f; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:22px 0; }}
  .card {{ background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:16px; }}
  .card .num {{ font-size:30px; font-weight:700; }}
  .block {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px 16px; margin:14px 0; }}
  .blabel {{ color:var(--dim); font-size:12px; text-transform:uppercase; letter-spacing:.06em; margin:10px 0 6px; }}
  .blabel:first-child {{ margin-top:0; }}
  .block pre {{ margin:0; white-space:pre-wrap; word-break:break-word; font-size:12.5px; line-height:1.5; }}
  .block.plain p {{ margin:0 0 4px; line-height:1.7; }}
  .block pre.fix {{ background:#0b2b1b; border-left:3px solid #30a46c; padding:10px 12px; }}
  .mono.kind {{ color:#d4af37; font-size:13px; margin-top:4px; }}
  .card .lbl {{ color:var(--dim); font-size:13px; margin-top:4px; }}
  section {{ margin-top:36px; }}
  h2 {{ font-size:20px; border-inline-start:3px solid var(--gold); padding-inline-start:10px; }}
  .finding, .round {{ background:var(--panel); border:1px solid var(--line); border-radius:14px;
        padding:18px; margin:14px 0; }}
  .fhead h3 {{ margin:10px 0 4px; font-size:17px; }}
  .chip {{ display:inline-block; padding:3px 9px; border-radius:999px; font-size:11px;
        border:1px solid var(--line); margin-inline-end:6px; }}
  .chip.bad {{ background:rgba(229,72,77,.14); border-color:rgba(229,72,77,.5); color:#ff9a9e; }}
  .chip.good {{ background:rgba(48,163,108,.14); border-color:rgba(48,163,108,.5); color:#6fe3ab; }}
  .chip.mid {{ background:rgba(245,197,24,.12); border-color:rgba(245,197,24,.4); color:#f5d76e; }}
  .chip.sev {{ background:transparent; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }}
  .dim {{ color:var(--dim); }}
  .small {{ font-size:12px; }}
  .detail {{ color:#c9d6ea; font-size:14px; line-height:1.7; }}
  ul.checks {{ list-style:none; padding:0; margin:10px 0; font-size:13px; }}
  ul.checks li {{ padding:4px 0; border-bottom:1px dashed rgba(30,43,66,.8); }}
  ul.checks li.ok::before {{ content:"PASS "; color:#5ee0a0; font-weight:700; }}
  ul.checks li.no::before {{ content:"FAIL "; color:#ff8a8f; font-weight:700; }}
  table {{ width:100%; border-collapse:collapse; margin-top:10px; font-size:12px; }}
  th {{ text-align:start; color:var(--dim); font-weight:600; border-bottom:1px solid var(--line); padding:6px; }}
  td {{ padding:6px; border-bottom:1px solid rgba(30,43,66,.55); vertical-align:top; }}
  .shot {{ width:100%; border-radius:10px; border:1px solid var(--line); margin-top:12px; }}
  .agent {{ font-size:13px; padding:8px 0; border-bottom:1px dashed rgba(30,43,66,.7); }}
  .note {{ background:var(--panel2); border:1px solid var(--line); border-radius:12px; padding:16px;
           font-size:13px; color:#c9d6ea; line-height:1.8; }}
  footer {{ margin-top:50px; color:var(--dim); font-size:12px; border-top:1px solid var(--line); padding-top:16px; }}
</style>
</head>
<body>
<div class="wrap">
<header>
  <div>
    <h1>Code<span>Duel</span> V3</h1>
    <div class="sub mono">{html.escape(duel_log.get('run_id',''))} &middot; {html.escape(duel_log.get('base_url',''))}</div>
    <div class="sub">{_t("وكيل هجوم ووكيل دفاع بيتخانقوا على هدف لوكال. مفيش ادعاء من غير استغلال حقيقي.",
                        "A red agent and a blue agent duelling over a local target. No claim without a working exploit.")}</div>
  </div>
  <div class="toggle">
    <button onclick="setLang('ar')">العربية</button>
    <button onclick="setLang('en')">English</button>
  </div>
</header>
{verdict_banner}
<div class="cards">{cards_html}</div>
{mgr_html}
{hr_html}

<section>
  <h2>{_t("الجولات", "Rounds")}</h2>
  {''.join(rounds_html)}
</section>

<section>
  <h2>{_t("الثغرات والأدلة", "Findings and evidence")}</h2>
  {''.join(findings_html) or f'<div class="note">{_t("مفيش نتائج مسجلة.", "No findings recorded.")}</div>'}
</section>

<section>
  <h2>{_t("كل المحاولات", "Every attempt")}</h2>
  <table>
    <tr><th>ID</th><th>{_t("مين", "agent")}</th><th>{_t("جولة", "round")}</th>
        <th>{_t("النوع", "vector")}</th><th>{_t("النتيجة", "verdict")}</th>
        <th>{_t("الطلب", "request")}</th></tr>
    {attempts_rows}
  </table>
</section>

<section>
  <h2>{_t("ثغرات المكتبات المنشورة", "Published advisories")}</h2>
  {f'<table><tr><th>ID</th><th>{_t("المكتبة", "package")}</th><th>{_t("الخطورة", "severity")}</th><th>{_t("الملخص", "summary")}</th><th>CVE</th></tr>{adv_rows}</table>' if adv_rows else f'<div class="note">{_t("مفيش استعلامات OSV في التشغيل ده.", "No OSV lookups in this run.")}</div>'}
</section>

<section>
  <h2>{_t("جودة وهشاشة (مش ثغرات)", "Quality and fragility (not vulnerabilities)")}</h2>
  {quality_html}
</section>

<section>
  <h2>{_t("مراجعة مستقلة للترقيع", "Independent patch review")}</h2>
  {reviews_html}
</section>

<section>
  <h2>{_t("الحدود والصراحة", "Limits and honesty")}</h2>
  <div class="note">
    <p>{_t("النطاق لوكال فقط (loopback). أي هدف بره 127.0.0.1 بيترفض قبل ما أي طلب يتبعت.",
          "Scope is loopback only. Any target outside 127.0.0.1 is refused before a request is sent.")}</p>
    <p>{_t("ثغرة تتسجل «مؤكدة» فقط لو الاستغلال اشتغل فعلاً واتحفظ دليله على القرص. غير كده تتسجل «مشكوك فيها» أو «فشل».",
          "A finding is CONFIRMED only when the exploit actually fired and its evidence is stored on disk. Otherwise it is SUSPECTED or FAILED.")}</p>
    <p>{_t("الترقيع يتقبل فقط لما إعادة نفس الهجوم تفشل بعد إعادة تشغيل الهدف.",
          "A patch is accepted only when the same attack fails after the target is restarted.")}</p>
    <p>{_t("اللقطات متاخدة من كروم headless على الهدف اللوكال نفسه، ومدمجة هنا كصور.",
          "Screenshots were taken by headless Chrome against the local target itself and are embedded here.")}</p>
  </div>
</section>

<footer>
  Verity V3 &middot; {len(attempts)} {_t("محاولة", "attempts")} &middot;
  {_t("النطاق", "scope")}: loopback &middot; {html.escape(duel_log.get('run_id',''))}
</footer>
</div>
<script>
function setLang(lang) {{
  document.querySelectorAll('[data-ar]').forEach(function (el) {{
    el.textContent = el.getAttribute('data-' + lang) || '';
  }});
  document.documentElement.lang = lang;
  document.documentElement.dir = (lang === 'ar') ? 'rtl' : 'ltr';
}}
setLang('{lang}');
</script>
</body>
</html>"""
    path = os.path.join(run_dir, "report.html")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(doc)
    return path
