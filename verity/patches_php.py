"""Blue team patches for PHP / Laravel targets.

Same rule as the Python set: a patch is only accepted when the attacker's
re-attack, with a different payload, fails afterwards. These transforms edit
the project's own routes file - never a framework file, never a config
allow-list.
"""
from __future__ import annotations

from .patches import Patch

PATCHES: dict[str, Patch] = {
    "no_rate_limit": Patch(
        "no_rate_limit",
        "Throttle the login POST route",
        "حد لمحاولات الدخول على مسار POST /login",
        [
            (
                "Route::post('/login', [AuthController::class, 'login'])->name('login.store');",
                "Route::post('/login', [AuthController::class, 'login'])"
                "->middleware('throttle:6,1')->name('login.store');",
            ),
        ],
    ),
    "weak_reset": Patch(
        "weak_reset",
        "Throttle the password reset request route",
        "حد لمحاولات طلب استرجاع كلمة السر",
        [
            (
                "Route::post('/forgot-password', [AuthController::class, 'sendResetLink'])->name('password.email');",
                "Route::post('/forgot-password', [AuthController::class, 'sendResetLink'])"
                "->middleware('throttle:3,1')->name('password.email');",
            ),
        ],
    ),
}
