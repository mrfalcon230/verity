"""Blue-team patches for the Node target.

Same contract as patches.py: text edits on the application's own source,
and a patch only counts when the attacker's re-attempt fails afterwards.
"""
from __future__ import annotations

from .patches import Patch

LOGIN_OLD = """    const filter = `u.username === '${username}' && u.password === '${password}'`;
    let found = null;
    try {
      found = users.find((u) => eval(filter));
    } catch (err) {
      return send(res, 500, `<h1>Login error</h1><pre>${err}</pre><p>filter: ${filter}</p>`);
    }"""

LOGIN_NEW = """    let found = null;
    try {
      found = users.find((u) => u.username === username && u.password === password);
    } catch (err) {
      return send(res, 401, '<h1>Wrong credentials</h1>');
    }"""

PATCHES: dict[str, Patch] = {
    "sqli_login": Patch(
        "sqli_login",
        "Compare credentials directly instead of evaluating a built filter",
        "مقارنة بيانات الدخول مباشرة بدل تقييم فلتر متبني من نص",
        [(LOGIN_OLD, LOGIN_NEW)],
    ),
    "sqli_error": Patch(
        "sqli_error",
        "Stop returning the built filter and the engine error",
        "إيقاف إرجاع الفلتر ونص خطأ المحرك",
        [(LOGIN_OLD, LOGIN_NEW)],
    ),
    "xss": Patch(
        "xss",
        "Escape the search term before it is written into HTML",
        "تهريب نص البحث قبل كتابته في HTML",
        [
            (
                "function json(res, status, obj, headers = {}) {",
                "function escapeHtml(value) {\n"
                "  return String(value).replace(/[&<>\"']/g, (c) => "
                "({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));\n"
                "}\n\n"
                "function json(res, status, obj, headers = {}) {",
            ),
            (
                "<h1>Results for ${q}</h1>",
                "<h1>Results for ${escapeHtml(q)}</h1>",
            ),
        ],
    ),
    "traversal": Patch(
        "traversal",
        "Resolve the download path and confine it to the static directory",
        "تثبيت مسار التحميل جوه مجلد الملفات العامة",
        [
            (
                "      const data = fs.readFileSync(path.join(STATIC, name));",
                "      const resolved = path.resolve(STATIC, name);\n"
                "      if (!resolved.startsWith(path.resolve(STATIC) + path.sep)) {\n"
                "        return send(res, 404, '<h1>not found</h1>');\n"
                "      }\n"
                "      const data = fs.readFileSync(resolved);",
            ),
        ],
    ),
    "cmdi": Patch(
        "cmdi",
        "Allow only a fixed set of commands instead of the whole shell",
        "السماح بقائمة أوامر ثابتة بدل الشِل كله",
        [
            (
                "    const cmd = url.searchParams.get('cmd') || 'id';\n    try {",
                "    const cmd = url.searchParams.get('cmd') || 'id';\n"
                "    const allowed = ['uptime', 'date', 'id'];\n"
                "    if (!allowed.includes(cmd)) {\n"
                "      return send(res, 400, '<h1>not allowed</h1>');\n"
                "    }\n"
                "    try {",
            ),
        ],
    ),
    "idor": Patch(
        "idor",
        "Require a session and check the order owner",
        "اشتراط جلسة والتحقق من مالك الأوردر",
        [
            (
                "    const order = orders.find((o) => o.id === Number(orderMatch[1]));",
                "    const caller = currentUser(req, url);\n"
                "    if (!caller) return json(res, 401, { error: 'auth required' });\n"
                "    const order = orders.find((o) => o.id === Number(orderMatch[1]));",
            ),
            (
                "    if (!order) return json(res, 404, { error: 'not found' });\n    return json(res, 200, order);",
                "    if (!order) return json(res, 404, { error: 'not found' });\n"
                "    if (order.owner !== caller.username) return json(res, 403, { error: 'forbidden' });\n"
                "    return json(res, 200, order);",
            ),
        ],
    ),
    "deser": Patch(
        "deser",
        "Parse the cart as data; never evaluate it",
        "تحليل السلة كبيانات، من غير تنفيذ",
        [
            ("      const value = cart.cart ? eval(cart.cart) : cart;",
             "      const value = cart;"),
        ],
    ),
    "info_leak": Patch(
        "info_leak",
        "Remove the diagnostic endpoint",
        "شيل الإندبوينت التشخيصي",
        [
            ("  if (p === '/debug/env' && req.method === 'GET') {\n    return json(res, 200, {",
             "  if (p === '/debug/env' && req.method === 'GET') {\n"
             "    return json(res, 404, { error: 'not found' });\n"
             "    return json(res, 200, {"),
        ],
    ),
    "weak_reset": Patch(
        "weak_reset",
        "Reset only with the current password; stop publishing birth_year",
        "إعادة التعيين بكلمة السر الحالية وإخفاء سنة الميلاد",
        [
            ("    const user = users.find((u) => u.username === username && u.birth_year === birth);",
             "    const current = form.get('current_password') || '';\n"
             "    const user = users.find((u) => u.username === username && u.password === current);"),
            ("      birth_year: user.birth_year, email: user.email,",
             "      email: user.email,"),
        ],
    ),
    "session_fixation": Patch(
        "session_fixation",
        "Always generate the session id",
        "توليد معرف الجلسة دايمًا",
        [
            ("    const sid = form.get('sid') || Math.random().toString(16).slice(2, 18);",
             "    const sid = Math.random().toString(16).slice(2, 18);"),
        ],
    ),
    "cookie_flags": Patch(
        "cookie_flags",
        "Mark the session cookie HttpOnly and SameSite",
        "تعليم كوكي الجلسة HttpOnly و SameSite",
        [
            ("'Set-Cookie': `sid=${sid}; Path=/`",
             "'Set-Cookie': `sid=${sid}; Path=/; HttpOnly; SameSite=Lax`"),
        ],
    ),
    "price_tampering": Patch(
        "price_tampering",
        "Price from the server catalogue; quantity validated",
        "السعر من كتالوج السيرفر والكمية بتتحقق",
        [
            (
                "    const qty = Number(form.get('qty') || '1');\n"
                "    const price = Number(form.get('price') || '0');\n"
                "    const total = price * qty;",
                "    const qty = Number(form.get('qty') || '1');\n"
                "    const catalogue = { '1': 45.5, '2': 9.0 };\n"
                "    const price = catalogue[item] || 0;\n"
                "    if (!Number.isInteger(qty) || qty < 1 || qty > 10) {\n"
                "      return json(res, 400, { ok: false, error: 'invalid quantity' });\n"
                "    }\n"
                "    const total = price * qty;",
            ),
        ],
    ),
}

PATCHES["negative_qty"] = PATCHES["price_tampering"]
