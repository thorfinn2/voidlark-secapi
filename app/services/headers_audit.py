"""Barème d'audit des en-têtes HTTP de sécurité."""

from dataclasses import dataclass

from app.config import Settings
from app.security.safe_http import safe_get

_STRICT_REFERRER = frozenset(
    {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
)
_WEAK_REFERRER = frozenset({"origin", "origin-when-cross-origin", "no-referrer-when-downgrade"})
_HSTS_MIN_AGE = 15_552_000


@dataclass
class HeaderMap:
    items: list[tuple[str, str]]

    def get(self, name: str) -> str | None:
        target = name.lower()
        for key, value in self.items:
            if key.lower() == target:
                return value
        return None

    def get_all(self, name: str) -> list[str]:
        target = name.lower()
        return [value for key, value in self.items if key.lower() == target]


def _csp_directives(value: str | None) -> dict[str, str]:
    if not value:
        return {}
    directives: dict[str, str] = {}
    for part in value.split(";"):
        piece = part.strip()
        if not piece:
            continue
        tokens = piece.split()
        directives[tokens[0].lower()] = " ".join(tokens[1:]).lower()
    return directives


def _score_hsts(headers: HeaderMap, scheme: str) -> dict:
    raw = headers.get("strict-transport-security")
    if scheme != "https":
        return _check(
            "hsts", "Strict-Transport-Security", 0, 20, False, "Sans effet sur une réponse HTTP."
        )
    if not raw:
        return _check("hsts", "Strict-Transport-Security", 0, 20, False, "En-tête absent.")
    directives = {part.strip().lower() for part in raw.split(";")}
    max_age = None
    for directive in directives:
        if directive.startswith("max-age="):
            try:
                max_age = int(directive.split("=", 1)[1].strip().strip('"'))
            except ValueError:
                max_age = None
    if max_age is None:
        return _check(
            "hsts", "Strict-Transport-Security", 0, 20, False, "max-age absent ou invalide."
        )
    score = 16 if max_age >= _HSTS_MIN_AGE else 8
    if "includesubdomains" in directives:
        score += 4
    passed = score == 20
    detail = f"max-age={max_age}"
    return _check("hsts", "Strict-Transport-Security", score, 20, passed, detail)


def _score_csp(directives: dict[str, str]) -> dict:
    if not directives:
        return _check("csp", "Content-Security-Policy", 0, 25, False, "En-tête absent.")
    score = 10
    default = directives.get("default-src", "")
    tokens = default.split()
    if tokens and "*" not in tokens:
        score += 8
    script = directives.get("script-src", default)
    if script and all(token not in script for token in ("'unsafe-inline'", "'unsafe-eval'", "*")):
        score += 7
    return _check(
        "csp",
        "Content-Security-Policy",
        score,
        25,
        score >= 25,
        "Politique présente.",
    )


def _score_framing(headers: HeaderMap, directives: dict[str, str]) -> dict:
    xfo = (headers.get("x-frame-options") or "").strip().lower()
    if xfo in {"deny", "sameorigin"}:
        return _check(
            "framing", "Protection anti-clickjacking", 10, 10, True, f"X-Frame-Options: {xfo}."
        )
    ancestors = directives.get("frame-ancestors")
    if ancestors is not None and ancestors.split() and "*" not in ancestors.split():
        return _check(
            "framing", "Protection anti-clickjacking", 10, 10, True, "frame-ancestors restrictif."
        )
    return _check("framing", "Protection anti-clickjacking", 0, 10, False, "Aucune protection.")


def _score_referrer(headers: HeaderMap) -> dict:
    raw = headers.get("referrer-policy")
    if not raw:
        return _check("referrer", "Referrer-Policy", 0, 10, False, "En-tête absent.")
    policies = [part.strip().lower() for part in raw.split(",") if part.strip()]
    chosen = policies[-1] if policies else ""
    if chosen in _STRICT_REFERRER:
        return _check("referrer", "Referrer-Policy", 10, 10, True, chosen)
    if chosen in _WEAK_REFERRER:
        return _check("referrer", "Referrer-Policy", 4, 10, False, chosen)
    return _check("referrer", "Referrer-Policy", 0, 10, False, chosen or "valeur inconnue")


def _cookie_flags(value: str) -> set[str]:
    flags: set[str] = set()
    for part in value.split(";")[1:]:
        flags.add(part.strip().lower().split("=", 1)[0])
    return flags


def _score_cookies(headers: HeaderMap) -> dict:
    cookies = headers.get_all("set-cookie")
    if not cookies:
        return _check("cookies", "Cookies", 5, 5, True, "Aucun cookie.")
    flags = [_cookie_flags(cookie) for cookie in cookies]
    if all({"secure", "httponly", "samesite"} <= flag for flag in flags):
        return _check("cookies", "Cookies", 5, 5, True, "Secure, HttpOnly et SameSite présents.")
    if all({"secure", "httponly"} <= flag for flag in flags):
        return _check("cookies", "Cookies", 3, 5, False, "SameSite manquant.")
    return _check("cookies", "Cookies", 0, 5, False, "Attributs de cookie incomplets.")


def _check(
    check_id: str, title: str, score: int, max_score: int, passed: bool, detail: str
) -> dict:
    return {
        "id": check_id,
        "title": title,
        "passed": passed,
        "score": score,
        "max_score": max_score,
        "detail": detail,
    }


def grade_letter(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def grade_headers(header_items: list[tuple[str, str]], scheme: str) -> dict:
    headers = HeaderMap(header_items)
    directives = _csp_directives(headers.get("content-security-policy"))
    checks = [
        _score_hsts(headers, scheme),
        _score_csp(directives),
        _check(
            "content-type-options",
            "X-Content-Type-Options",
            10 if (headers.get("x-content-type-options") or "").strip().lower() == "nosniff" else 0,
            10,
            (headers.get("x-content-type-options") or "").strip().lower() == "nosniff",
            "nosniff."
            if (headers.get("x-content-type-options") or "").strip().lower() == "nosniff"
            else "Absent ou incorrect.",
        ),
        _score_framing(headers, directives),
        _score_referrer(headers),
        _check(
            "permissions-policy",
            "Permissions-Policy",
            10 if (headers.get("permissions-policy") or "").strip() else 0,
            10,
            bool((headers.get("permissions-policy") or "").strip()),
            "Présent." if (headers.get("permissions-policy") or "").strip() else "Absent.",
        ),
        _score_coop(headers),
        _score_isolation(headers),
        _score_cookies(headers),
    ]
    penalties = []
    if (headers.get("server") or "").strip():
        penalties.append(
            {"id": "server_disclosure", "points": -3, "detail": "L'en-tête Server est présent."}
        )
    if (headers.get("x-powered-by") or "").strip():
        penalties.append(
            {"id": "x_powered_by", "points": -3, "detail": "L'en-tête X-Powered-By est présent."}
        )
    if (headers.get("access-control-allow-origin") or "").strip() == "*":
        penalties.append(
            {"id": "cors_wildcard", "points": -4, "detail": "Access-Control-Allow-Origin vaut *."}
        )
    raw = sum(check["score"] for check in checks) + sum(item["points"] for item in penalties)
    score = max(0, min(100, raw))
    return {"score": score, "grade": grade_letter(score), "checks": checks, "penalties": penalties}


def _score_coop(headers: HeaderMap) -> dict:
    value = (headers.get("cross-origin-opener-policy") or "").strip().lower()
    if value == "same-origin":
        return _check("coop", "Cross-Origin-Opener-Policy", 5, 5, True, value)
    if value == "same-origin-allow-popups":
        return _check("coop", "Cross-Origin-Opener-Policy", 3, 5, False, value)
    return _check("coop", "Cross-Origin-Opener-Policy", 0, 5, False, "Absent ou faible.")


def _score_isolation(headers: HeaderMap) -> dict:
    corp = (headers.get("cross-origin-resource-policy") or "").strip().lower()
    coep = (headers.get("cross-origin-embedder-policy") or "").strip().lower()
    if corp in {"same-origin", "same-site"} or coep == "require-corp":
        return _check("isolation", "CORP / COEP", 5, 5, True, corp or coep)
    if corp == "cross-origin":
        return _check("isolation", "CORP / COEP", 1, 5, False, corp)
    return _check("isolation", "CORP / COEP", 0, 5, False, "Absent.")


async def audit_url(url: str, settings: Settings) -> dict:
    fetched = await safe_get(url, settings)
    scheme = fetched.final_url.split(":", 1)[0]
    graded = grade_headers(fetched.headers, scheme)
    graded.update(
        {
            "url": url,
            "final_url": fetched.final_url,
            "status_code": fetched.status,
            "redirects": fetched.redirects,
            "resolved_address": fetched.resolved_address,
        }
    )
    return graded
