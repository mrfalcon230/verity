"""Blue team: real source patches.

Each patch is a text transform on the target's own source. A patch is only
reported as effective when the attacker's re-attempt, run from scratch,
fails afterwards - never because the code "looks fixed" now.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Callable


@dataclass
class Patch:
    kind: str
    name_en: str
    name_ar: str
    edits: list[tuple[str, str]]


PATCHES: dict[str, Patch] = {
    "sqli_login": Patch(
        "sqli_login",
        "Parameterise the login query and stop echoing SQL errors",
        "تحويل استعلام الدخول لـ parameterized وإيقاف طباعة أخطاء SQL",
        [
            (
                '        query = f"SELECT username, role FROM users WHERE username=\'{username}\' AND password=\'{password}\'"',
                '        query = "SELECT username, role FROM users WHERE username=? AND password=?"\n'
                '        params = (username, password)',
            ),
            (
                "            row = con.execute(query).fetchone()",
                "            row = con.execute(query, params).fetchone()",
            ),
            (
                '            self.send_html(500, f"<h1>Login error</h1><pre>{exc}</pre><p>query: {query}</p>")',
                '            self.send_html(401, "<h1>Wrong credentials</h1>")',
            ),
        ],
    ),
    "xss": Patch(
        "xss",
        "Escape the search term before it reaches HTML",
        "تهريب نص البحث قبل ما يدخل HTML",
        [
            ("import json\nimport os", "import html\nimport json\nimport os"),
            (
                'f"<html><body><h1>Results for {q}</h1><p>0 products found.</p></body></html>"',
                'f"<html><body><h1>Results for {html.escape(q)}</h1><p>0 products found.</p></body></html>"',
            ),
        ],
    ),
    "traversal": Patch(
        "traversal",
        "Resolve the download path and confine it to the static directory",
        "تثبيت مسار التحميل جوه مجلد الملفات العامة",
        [
            (
                "        path = os.path.join(STATIC_DIR, name)",
                "        path = os.path.realpath(os.path.join(STATIC_DIR, name))\n"
                "        if not path.startswith(os.path.realpath(STATIC_DIR) + os.sep):\n"
                '            self.send_html(404, "<h1>not found</h1>")\n'
                '            log_line(f"GET /download 404 file={name!r}")\n'
                "            return",
            ),
        ],
    ),
    "cmdi": Patch(
        "cmdi",
        "Validate the host and drop shell=True",
        "التحقق من الهوست وإلغاء shell=True",
        [
            ("import json\nimport os", "import json\nimport os\nimport re"),
            (
                '        cmd = f"ping -c 1 -W 1 {host}"',
                '        if not re.fullmatch(r"[A-Za-z0-9_.\\-]{1,253}", host):\n'
                '            self.send_html(400, "<h1>invalid host</h1>")\n'
                "            return\n"
                '        cmd = ["ping", "-c", "1", "-W", "1", host]',
            ),
            (
                "            out = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, timeout=6)",
                "            out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, timeout=6)",
            ),
        ],
    ),
    "idor": Patch(
        "idor",
        "Require a session and check object ownership",
        "اشتراط جلسة والتحقق من ملكية الكائن",
        [
            (
                '        order_id = int(self.path_args["id"])\n        con = db()',
                '        order_id = int(self.path_args["id"])\n'
                "        caller = self.current_user()\n"
                "        if not caller:\n"
                '            self.send_json(401, {"error": "auth required"})\n'
                '            log_line(f"GET /api/orders/{order_id} 401")\n'
                "            return\n"
                "        con = db()",
            ),
            (
                '            log_line(f"GET /api/orders/{order_id} 404")\n            return',
                '            log_line(f"GET /api/orders/{order_id} 404")\n            return\n'
                '        if row["owner"] != caller:\n'
                '            self.send_json(403, {"error": "forbidden"})\n'
                '            log_line(f"GET /api/orders/{order_id} 403 caller={caller}")\n'
                "            return",
            ),
        ],
    ),
    "deser": Patch(
        "deser",
        "Use yaml.safe_load for untrusted bodies",
        "استخدام yaml.safe_load للبيانات غير الموثوقة",
        [
            (
                "            data = yaml.load(self.body_text, Loader=yaml.FullLoader)",
                "            data = yaml.safe_load(self.body_text)",
            ),
        ],
    ),
    "info_leak": Patch(
        "info_leak",
        "Remove the diagnostic endpoint from the routes",
        "شيل الإندبوينت التشخيصي من المسارات",
        [
            (
                "    def debug_env(self):\n        env = {",
                "    def debug_env(self):\n"
                '        self.send_json(404, {"error": "not found"})\n'
                "        return\n"
                "        env = {",
            ),
        ],
    ),
    "weak_reset": Patch(
        "weak_reset",
        "Reset only with the current password; stop publishing birth_year",
        "إعادة التعيين بكلمة السر الحالية فقط وإخفاء سنة الميلاد",
        [
            (
                '        row = con.execute("SELECT id FROM users WHERE username=? AND birth_year=?",\n'
                "                          (username, birth_year)).fetchone()",
                '        current_password = self.params.get("current_password", [""])[0]\n'
                '        row = con.execute("SELECT id FROM users WHERE username=? AND password=?",\n'
                "                          (username, current_password)).fetchone()",
            ),
            (
                '            "birth_year": row["birth_year"], "email": row["email"],\n'
                '            "reset_policy": "verify birth_year",',
                '            "email": row["email"],',
            ),
        ],
    ),
    "session_fixation": Patch(
        "session_fixation",
        "Always regenerate the session id",
        "توليد معرف جلسة جديد دايمًا",
        [
            (
                '        supplied = self.params.get("sid", [None])[0]',
                "        supplied = None  # session ids are always regenerated",
            ),
        ],
    ),
    "cookie_flags": Patch(
        "cookie_flags",
        "Mark the session cookie HttpOnly and SameSite",
        "تعليم كوكي الجلسة HttpOnly و SameSite",
        [
            (
                '            "Set-Cookie": f"sid={sid}; Path=/",',
                '            "Set-Cookie": f"sid={sid}; Path=/; HttpOnly; SameSite=Lax",',
            ),
        ],
    ),
    "price_tampering": Patch(
        "price_tampering",
        "Price comes from the server catalogue; quantity is validated",
        "السعر من كتالوج السيرفر والكمية بتتحقق",
        [
            ('        try:\n            total = float(price) * int(qty)\n        except ValueError:\n            total = 0.0', '        prices = {"1": 89.00, "2": 15.25}\n        price = str(prices.get(item_id, 0.0))\n        try:\n            qty_int = int(qty)\n        except ValueError:\n            qty_int = 0\n        if qty_int < 1 or qty_int > 10:\n            self.send_json(400, {"ok": False, "error": "invalid quantity"})\n            return\n        total = float(price) * qty_int'),
        ],
    ),
    "no_rate_limit": Patch(
        "no_rate_limit",
        "Throttle repeated failed logins per account",
        "حد لمحاولات الدخول الفاشلة لكل حساب",
        [
            ("SESSIONS: dict[str, str] = {}",
             "SESSIONS: dict[str, str] = {}\nFAILED_LOGINS: dict[str, list] = {}"),
            ('        username = self.params.get("username", [""])[0]\n        password = self.params.get("password", [""])[0]\n        con = db()', '        username = self.params.get("username", [""])[0]\n        password = self.params.get("password", [""])[0]\n        now = time.time()\n        window = FAILED_LOGINS.setdefault(username, [])\n        window[:] = [t for t in window if now - t < 60]\n        if len(window) >= 5:\n            self.send_json(429, {"error": "too many attempts"})\n            log_line(f"POST /login 429 user={username!r}")\n            return\n        con = db()'),
            ('        if not row:\n            self.send_html(401, "<h1>Wrong credentials</h1>")', '        if not row:\n            FAILED_LOGINS.setdefault(username, []).append(time.time())\n            self.send_html(401, "<h1>Wrong credentials</h1>")'),
        ],
    ),

}

# sqli_error is closed by the same edit as sqli_login
PATCHES["sqli_error"] = PATCHES["sqli_login"]
PATCHES["negative_qty"] = PATCHES["price_tampering"]


def apply(patches: list[Patch], source: str) -> tuple[str, list[dict[str, object]]]:
    """Apply edits in order; report every edit that did not match."""
    text = source
    report: list[dict[str, object]] = []
    for patch in patches:
        changed = 0
        for old, new in patch.edits:
            if old in text:
                text = text.replace(old, new, 1)
                changed += 1
            elif new.split("\n")[0] in text:
                changed += 1  # already applied
        report.append({
            "kind": patch.kind,
            "name_en": patch.name_en,
            "name_ar": patch.name_ar,
            "edits": len(patch.edits),
            "applied": changed,
            "complete": changed == len(patch.edits),
        })
    return text, report


def find_source_file(project_dir: str) -> str | None:
    """The file that owns the routes: routes/web.php for Laravel, else the
    single entry file the lab uses."""
    for candidate in ("routes/web.php", "routes/api.php"):
        path = os.path.join(project_dir, candidate)
        if os.path.exists(path):
            return path
    candidates: list[tuple[int, str]] = []
    for dirpath, dirnames, filenames in os.walk(project_dir):
        dirnames[:] = [d for d in dirnames if d not in
                       (".git", "vendor", "__pycache__", "static", "node_modules")]
        for name in filenames:
            if not name.endswith((".py", ".js", ".mjs", ".cjs", ".ts")):
                continue
            path = os.path.join(dirpath, name)
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError:
                continue
            score = (len(re.findall(r"@route\(", text)) + text.count("def do_GET")
                     + text.count("req.method") + text.count("server.listen"))
            if score:
                candidates.append((score, path))
    if not candidates:
        return None
    candidates.sort(reverse=True)
    return candidates[0][1]


def select(stack: str) -> dict[str, "Patch"]:
    """Return the patch set that belongs to the target's stack."""
    if stack == "node":
        from .patches_node import PATCHES as NODE_PATCHES
        return NODE_PATCHES
    if stack in ("php-laravel", "php"):
        from .patches_php import PATCHES as PHP_PATCHES
        return PHP_PATCHES
    return PATCHES
