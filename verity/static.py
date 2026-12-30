"""Static analysis: a small, honest rule set.

Each rule reports *evidence in the source*, never a verdict. A rule hit
becomes a SUSPECTED finding; it only becomes CONFIRMED when the exploit
module makes it fire against the running target and the verifier accepts
the proof.
"""
from __future__ import annotations

import os
import re
from typing import Any

from . import recon

RULES: list[dict[str, Any]] = [
    {
        "id": "php-request-all",
        "kind": "mass_assignment",
        "severity": "medium",
        "title_en": "Whole request merged into a model/array",
        "title_ar": "الطلب كله بيتدمج في موديل/مصفوفة",
        "pattern": re.compile(r"""\$request->all\(\)"""),
        "note_en": "every field the client sends is accepted, including ones never meant to be set",
        "note_ar": "كل حقل يبعته العميل بيتقبل، حتى اللي مش المفروض يتحدد",
    },
    {
        "id": "php-raw-sql",
        "kind": "sqli",
        "severity": "critical",
        "title_en": "Raw SQL expression",
        "title_ar": "تعبير SQL خام",
        # Only a raw fragment with a variable inside it can carry injection.
        # A constant expression ("COUNT(*) as total", "CASE WHEN ... THEN 0")
        # is not a finding - flagging it produced 22 false criticals.
        "pattern": re.compile(
            r"""(?:whereRaw|DB::raw|selectRaw|orderByRaw|havingRaw)\(\s*["'][^"']*\$"""),
        "note_en": "a variable is interpolated into a raw SQL fragment",
        "note_ar": "متغير داخل نص SQL خام - ده اللي يقدر يتحوّل لحقن",
    },
    {
        "id": "php-upload-extension",
        "kind": "upload",
        "severity": "high",
        "title_en": "Upload stored with the client-supplied extension",
        "title_ar": "رفع ملف بيتخزن بامتداد جاي من العميل",
        "pattern": re.compile(r"""getClientOriginalExtension\(\)"""),
        "note_en": "no mime/extension allow-list before the file is written",
        "note_ar": "مفيش قائمة مسموحة للامتداد أو النوع قبل الكتابة",
    },
    {
        "id": "php-strip-tags-allowlist",
        "kind": "xss",
        "severity": "high",
        "title_en": "HTML filter allows iframe/embed/style",
        "title_ar": "فلتر HTML بيسمح بـiframe/embed/style",
        # The alternation must stay inside the strip_tags() call: as a bare
        # alternation it matched every Blade file containing <style>.
        "pattern": re.compile(r"""strip_tags\([^)]*(?:<iframe|<embed|<style)"""),
        "note_en": "tag stripping that keeps iframe/embed lets stored markup execute or frame the page",
        "note_ar": "فلتر بيسيب iframe/embed يعني ماركب مخزّن بيفضل شغال",
    },
    {
        "id": "php-unsafe-call",
        "kind": "deser",
        "severity": "critical",
        "title_en": "unserialize/eval/shell execution",
        "title_ar": "unserialize/eval/تنفيذ شِل",
        "pattern": re.compile(r"""\bunserialize\(|\beval\(|shell_exec\(|proc_open\(|passthru\("""),
        "note_en": "if any of these receives request data it is code execution",
        "note_ar": "لو أي واحد فيهم بياخد بيانات طلب يبقى تنفيذ كود",
    },
    {
        "id": "php-auth-missing",
        "kind": "authz",
        "severity": "high",
        "title_en": "Route file with no authentication middleware",
        "title_ar": "ملف مسارات بدون أي middleware توثيق",
        "pattern": re.compile(r"""Route::(?:get|post|put|delete|apiResource)\(""", re.I),
        "note_en": "protection depends on each controller remembering its own guard",
        "note_ar": "الحماية معتمدة على إن كل كونترولر يفتكر الـguard بتاعه",
        "file_scoped": "routes/api.php",
        "require_absent": "auth",
    },
    {
        "id": "next-localstorage-token",
        "kind": "token_storage",
        "severity": "medium",
        "title_en": "Access token kept in localStorage",
        "title_ar": "توكن الوصول متخزن في localStorage",
        "pattern": re.compile(r"""localStorage\.(?:getItem|setItem)\(\s*["'](?:auth|token|accessToken)"""),
        "note_en": "any XSS on the origin can read the token",
        "note_ar": "أي XSS على نفس الأصل يقدر يقرا التوكن",
    },
    {
        "id": "next-public-secret",
        "kind": "secret_exposure",
        "severity": "high",
        "title_en": "Secret exposed through a NEXT_PUBLIC variable",
        "title_ar": "سر متعرض عبر متغير NEXT_PUBLIC",
        "pattern": re.compile(r"""NEXT_PUBLIC_[A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASSWORD)"""),
        "note_en": "NEXT_PUBLIC_ values are shipped to the browser",
        "note_ar": "قيم NEXT_PUBLIC_ بتتبعت للمتصفح",
    },
    {
        "id": "js-dangerously-set-html",
        "kind": "xss",
        "severity": "medium",
        "title_en": "dangerouslySetInnerHTML",
        "title_ar": "dangerouslySetInnerHTML",
        "pattern": re.compile(r"""dangerouslySetInnerHTML"""),
        "note_en": "raw HTML reaches the DOM; check the source of that HTML",
        "note_ar": "HTML خام بيوصل للـDOM؛ راجع مصدره",
    },
    {
        "id": "js-eval-input",
        "kind": "deser",
        "severity": "critical",
        "title_en": "eval() on request data",
        "title_ar": "eval() على بيانات الطلب",
        "pattern": re.compile(r"""eval\(\s*(?:filter|req|body|cart|input|payload)"""),
        "note_en": "attacker-controlled text is executed as JavaScript",
        "note_ar": "نص من المهاجم بيتنفذ كجافاسكريبت",
    },
    {
        "id": "js-shell-exec",
        "kind": "cmdi",
        "severity": "critical",
        "title_en": "Shell command from a request parameter",
        "title_ar": "أمر شِل من بارامتر في الطلب",
        "pattern": re.compile(r"""(?:execSync|exec|spawnSync|spawn)\(\s*(?:cmd|command|req\.|url\.searchParams)"""),
        "note_en": "the command string comes straight from the caller",
        "note_ar": "نص الأمر جاي من العميل مباشرة",
    },
    {
        "id": "js-path-join",
        "kind": "traversal",
        "severity": "high",
        "title_en": "File read from a joined path",
        "title_ar": "قراءة ملف من مسار متجمع",
        "pattern": re.compile(r"""readFile(?:Sync)?\(\s*path\.join\(|sendFile\(\s*path\.join\("""),
        "note_en": "no resolve/prefix check before the read",
        "note_ar": "مفيش فحص للمسار قبل القراءة",
    },
    {
        "id": "js-html-template",
        "kind": "xss",
        "severity": "medium",
        "title_en": "Request value interpolated into an HTML template",
        "title_ar": "قيمة من الطلب داخل تمبلت HTML",
        "pattern": re.compile(r"""<h1>[^<]*\$\{\s*(?:q|query|name|term)\s*\}"""),
        "note_en": "no escaping before the response is written",
        "note_ar": "مفيش escaping قبل كتابة الرد",
    },
    {
        "id": "js-sql-string",
        "kind": "sqli",
        "severity": "critical",
        "title_en": "Query/filter assembled from strings",
        "title_ar": "استعلام/فلتر متجمع من نصوص",
        "pattern": re.compile(r"""(?:SELECT|WHERE|filter)\s*=?\s*`[^`]*\$\{(?:username|password|q|id)"""),
        "note_en": "input is concatenated into the query text",
        "note_ar": "المدخلات بتتدمج في نص الاستعلام",
    },
    {
        "id": "py-sql-fstring",
        "kind": "sqli",
        "severity": "critical",
        "title_en": "SQL string assigned with interpolated user input",
        "title_ar": "نص SQL متبني بتداخل مدخلات المستخدم",
        "pattern": re.compile(r"(?:query|sql|statement)\s*=\s*f[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\"']*\{", re.I),
        "note_en": "the statement is assembled with an f-string, so quotes in input change the query",
        "note_ar": "الاستعلام متجمع بـ f-string فأي علامة تنصيص في المدخلات بتغيّر الاستعلام",
    },
    {
        "id": "py-html-interpolate",
        "kind": "xss",
        "severity": "medium",
        "title_en": "HTML response built by interpolating request data",
        "title_ar": "رد HTML مبني بتداخل بيانات الطلب",
        "pattern": re.compile(r"f[\"'][^\"']*<[a-zA-Z][^\"']*\{(?:q|query|name|term|search|user)\b"),
        "note_en": "the parameter lands in markup with no escaping",
        "note_ar": "البارامتر بيدخل الماركب من غير escaping",
    },
    {
        "id": "py-exception-in-response",
        "kind": "verbose_error",
        "severity": "low",
        "title_en": "Exception object rendered into the response",
        "title_ar": "كائن الاستثناء بيتطبع في الرد",
        "pattern": re.compile(r"(?:send_html|send_json|wfile\.write)\([^)]*\{(?:exc|e|error|err)\}"),
        "note_en": "internal error text is returned to the caller",
        "note_ar": "نص الخطأ الداخلي بيرجع للعميل",
    },
    {
        "id": "py-sql-concat",
        "kind": "sqli",
        "severity": "critical",
        "title_en": "SQL query built by string interpolation",
        "title_ar": "استعلام SQL مبني بدمج النصوص",
        "pattern": re.compile(r"""(?:execute|executemany|executescript)\(\s*(?:f|)["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*(?:\{|\%s?|\"\s*\+)""", re.I),
        "note_en": "user input reaches the SQL string directly; parameter binding is absent",
        "note_ar": "مدخلات المستخدم بتوصل لنص الاستعلام مباشرة من غير parameter binding",
    },
    {
        "id": "py-command-shell",
        "kind": "cmdi",
        "severity": "critical",
        "title_en": "Shell command built from request data",
        "title_ar": "أمر شِل مبني من بيانات الطلب",
        "pattern": re.compile(r"""(?:os\.system|os\.popen|subprocess\.(?:run|call|check_output|Popen))\([^)]*(?:shell\s*=\s*True|\+)"""),
        "note_en": "shell=True with concatenated input allows command injection",
        "note_ar": "shell=True مع دمج المدخلات بيسمح بحقن أوامر",
    },
    {
        "id": "py-path-join",
        "kind": "traversal",
        "severity": "high",
        "title_en": "File path joined with request parameter",
        "title_ar": "مسار ملف متجمع مع بارامتر من الطلب",
        "pattern": re.compile(r"""open\(\s*(?:os\.path\.join\([^)]*\)|[A-Za-z_][\w.]*\s*\+)"""),
        "note_en": "no normalisation/allow-list before open(); ../ escapes the base directory",
        "note_ar": "مفيش تطبيع أو قائمة مسموحة قبل open() فـ ../ بيخرج بره المجلد",
    },
    {
        "id": "py-yaml-load",
        "kind": "deser",
        "severity": "critical",
        "title_en": "yaml.load on untrusted input",
        "title_ar": "yaml.load على مدخلات غير موثوقة",
        "pattern": re.compile(r"""yaml\.load\((?!.*SafeLoader)[^)]*\)"""),
        "note_en": "Loader=FullLoader still resolves python/object tags -> code execution",
        "note_ar": "FullLoader لسه بيفك تاجات python/object يعني تنفيذ كود",
    },
    {
        "id": "py-pickle",
        "kind": "deser",
        "severity": "critical",
        "title_en": "pickle.loads on untrusted input",
        "title_ar": "pickle.loads على مدخلات غير موثوقة",
        "pattern": re.compile(r"""pickle\.loads?\("""),
        "note_en": "pickle is code execution by design",
        "note_ar": "pickle تنفيذ كود بطبيعته",
    },
    {
        "id": "py-html-format",
        "kind": "xss",
        "severity": "medium",
        "title_en": "Request parameter interpolated into HTML",
        "title_ar": "بارامتر من الطلب داخل HTML من غير تهريب",
        "pattern": re.compile(r"""(?:text/html|Content-Type.*html)[\s\S]{0,400}?(?:f["'][^"']*\{|<[^>]*>\s*["']\s*\+\s*|%\s*(?:q|query|name|term|search))"""),
        "note_en": "no HTML escaping before the response is written",
        "note_ar": "مفيش escaping قبل كتابة الرد",
    },
    {
        "id": "py-debug-endpoint",
        "kind": "info_leak",
        "severity": "high",
        "title_en": "Debug/diagnostic endpoint exposed",
        "title_ar": "إندبوينت تشخيصي مكشوف",
        "pattern": re.compile(r"""/debug(?:/[\w\-]+)?|DEBUG\s*=\s*True"""),
        "note_en": "diagnostics leak environment/secrets to any caller",
        "note_ar": "التشخيص بيسرّب البيئة والأسرار لأي حد",
    },
    {
        "id": "py-verbose-error",
        "kind": "verbose_error",
        "severity": "low",
        "title_en": "Exception text returned to the client",
        "title_ar": "نص الاستثناء بيرجع للعميل",
        "pattern": re.compile(r"""(?:send_error|self\.wfile\.write|return).{0,80}(?:str\(exc\)|traceback\.format_exc|e\.args|Exception as)"""),
        "note_en": "internal error detail helps an attacker tune an injection",
        "note_ar": "تفاصيل الخطأ بتساعد المهاجم يظبط الحقن",
    },
    {
        "id": "py-weak-reset",
        "kind": "weak_reset",
        "severity": "low",
        "title_en": "Password reset verified by a guessable fact",
        "title_ar": "إعادة تعيين كلمة السر بتتحقق بحقيقة قابلة للتخمين",
        "pattern": re.compile(r"""(?:reset|recover)[\s\S]{0,300}?(?:birth|year|hint|question)""", re.I),
        "note_en": "a single low-entropy answer resets the password",
        "note_ar": "إجابة واحدة ضعيفة كفاية لإعادة تعيين كلمة السر",
    },
    {
        "id": "py-session-param",
        "kind": "session_fixation",
        "severity": "medium",
        "title_en": "Session id accepted from the URL",
        "title_ar": "معرف الجلسة بيتقبل من الرابط",
        "pattern": re.compile(r"""(?:sid|session)\s*=\s*(?:query|params|GET)[\s\S]{0,200}?Set-Cookie|(?:query\.get|params\.get)\(\s*["']sid["']""", re.I),
        "note_en": "an attacker-chosen id is adopted instead of regenerated",
        "note_ar": "المعرف اللي المهاجم يختاره بيتقبل بدل ما يتولد من جديد",
    },
    {
        "id": "py-cookie-flags",
        "kind": "cookie_flags",
        "severity": "low",
        "title_en": "Session cookie without HttpOnly/Secure",
        "title_ar": "كوكي الجلسة بدون HttpOnly/Secure",
        "pattern": re.compile(r"""Set-Cookie[^\n]{0,120}"""),
        "note_en": "JavaScript can read the session cookie",
        "note_ar": "جافاسكريبت تقدر تقرا كوكي الجلسة",
    },
    {
        "id": "py-idor",
        "kind": "idor",
        "severity": "high",
        "title_en": "Object fetched by id without an owner check",
        "title_ar": "الكائن بيتجاب بالـ id من غير التحقق من المالك",
        "pattern": re.compile(r"""(?:orders|users|invoices|files)[\s\S]{0,120}?(?:fetchone|find_one|objects\.get|query\()[^)]*\)""", re.I),
        "note_en": "the id comes from the request; ownership is not compared",
        "note_ar": "الـ id جاي من الطلب ومفيش مقارنة بالمالك",
    },
]


# A rule belongs to the language it was written for. Running the Python rules
# over PHP produced invented "high" IDOR findings on Laravel controllers
# (Order::query() matched py-idor), which is the one thing a proof-first tool
# must never do: a false high is a claim without proof.
LANG_BY_PREFIX: dict[str, set[str]] = {
    "php": {"php"},
    "next": {"javascript", "typescript"},
    "js": {"javascript", "typescript"},
    "py": {"python"},
}

EXT_LANG: dict[str, str] = {
    ".py": "python",
    ".php": "php",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
}


def rule_langs(rule_id: str) -> set[str]:
    """Languages a rule may run on. Empty means language-agnostic."""
    return LANG_BY_PREFIX.get(rule_id.split("-", 1)[0], set())


def file_lang(entry: dict[str, Any]) -> str:
    return EXT_LANG.get(str(entry.get("ext", "")).lower(), "")


def _snippet(text: str, start: int, radius: int = 90) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), start + radius)
    return text[lo:hi].replace("\n", " ⏎ ")


def scan(root: str) -> dict[str, Any]:
    files = recon.list_files(root)
    code = recon.code_files(root, files)
    candidates: list[dict[str, Any]] = []
    langs_by_rule = {rule["id"]: rule_langs(rule["id"]) for rule in RULES}
    for entry in code:
        text = recon.read_text(entry["abs"])
        if not text:
            continue
        lang = file_lang(entry)
        for rule in RULES:
            required_langs = langs_by_rule[rule["id"]]
            if required_langs and lang not in required_langs:
                continue
            scoped = rule.get("file_scoped")
            if scoped and not entry["path"].endswith(scoped):
                continue
            if rule.get("require_absent") and rule["require_absent"] in text:
                continue
            for match in rule["pattern"].finditer(text):
                line = text[: match.start()].count("\n") + 1
                candidates.append({
                    "rule": rule["id"],
                    "kind": rule["kind"],
                    "severity": rule["severity"],
                    "title_en": rule["title_en"],
                    "title_ar": rule["title_ar"],
                    "note_en": rule["note_en"],
                    "note_ar": rule["note_ar"],
                    "file": os.path.relpath(entry["abs"], root),
                    "line": line,
                    "snippet": _snippet(text, match.start()),
                })
                break  # one hit per rule per file is enough to open a finding
    # de-duplicate by (rule, file)
    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, Any]] = []
    for cand in candidates:
        key = (cand["rule"], cand["file"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(cand)
    return {"candidates": unique, "rules": len(RULES), "files_scanned": len(code)}
