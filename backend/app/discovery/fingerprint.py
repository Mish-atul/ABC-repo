"""Deterministic fingerprint rules. A version is recorded only when the evidence states one."""

import re
from dataclasses import dataclass, field

V = r"(\d+(?:\.\d+){1,3}[a-z]?(?:-[\w.+~]+)?)"


@dataclass(frozen=True)
class Rule:
    id: str
    product: str
    category: str
    where: str  # header:<name> | html | script_url | body
    pattern: re.Pattern[str]
    confidence: str


def _r(id: str, product: str, category: str, where: str, pattern: str, confidence: str) -> Rule:
    return Rule(id, product, category, where, re.compile(pattern, re.I), confidence)


RULES = [
    _r("hdr-nginx", "nginx", "Web server", "header:server", rf"nginx(?:/{V})?", "Medium"),
    _r("hdr-apache", "Apache HTTP Server", "Web server", "header:server", rf"apache(?:/{V})?(?!-)", "Medium"),
    _r("hdr-iis", "Microsoft IIS", "Web server", "header:server", rf"microsoft-iis(?:/{V})?", "Medium"),
    _r("hdr-cloudflare", "Cloudflare", "CDN/WAF", "header:server", r"^cloudflare$", "Medium"),
    _r("hdr-cloudfront", "Amazon CloudFront", "CDN/WAF", "header:via", r"cloudfront", "Medium"),
    _r("hdr-express", "Express", "Framework", "header:x-powered-by", r"^express$", "Medium"),
    _r("hdr-php", "PHP", "Language/runtime", "header:x-powered-by", rf"php(?:/{V})?", "Medium"),
    _r("hdr-aspnet", "ASP.NET", "Framework", "header:x-powered-by", r"asp\.net", "Medium"),
    _r(
        "body-express-error",
        "Express",
        "Framework",
        "body",
        r"\(Express\s+([~^]?\d+(?:\.\d+){1,3})\)",
        "Medium",
    ),
    _r(
        "html-generator-wp",
        "WordPress",
        "CMS",
        "html",
        rf"<meta[^>]+generator[^>]+wordpress(?:\s+{V})?",
        "Medium",
    ),
    _r(
        "html-generator-drupal",
        "Drupal",
        "CMS",
        "html",
        r"<meta[^>]+generator[^>]+drupal(?:\s+(\d+))?",
        "Medium",
    ),
    _r("html-angular-version", "Angular", "Framework", "html", rf"ng-version=[\"']{V}", "High"),
    _r("html-angular-root", "Angular", "Framework", "html", r"<app-root[\s>]", "Low"),
    _r(
        "js-angular-version",
        "Angular",
        "Framework",
        "body",
        r"\"ng-version\",\s*\"(\d+\.\d+\.\d+)\"",
        "Medium",
    ),
    _r("hdr-openssl", "OpenSSL", "Library", "header:server", rf"openssl/{V}", "Medium"),
    _r("hdr-php-server", "PHP", "Language/runtime", "header:server", rf"php/{V}", "Medium"),
    _r("hdr-os-debian", "Debian", "Operating system", "header:server", r"\((?:debian)\)|deb\d+u\d+", "Medium"),
    _r("hdr-os-ubuntu", "Ubuntu", "Operating system", "header:server", r"\(ubuntu\)|ubuntu\d", "Medium"),
    _r("hdr-os-ubuntu-php", "Ubuntu", "Operating system", "header:x-powered-by", r"ubuntu\d", "Medium"),
    _r("hdr-os-debian-php", "Debian", "Operating system", "header:x-powered-by", r"deb\d+u\d+", "Medium"),
    _r("hdr-os-rhel", "Red Hat Enterprise Linux", "Operating system", "header:server", r"\(red hat", "Medium"),
    _r(
        "hdr-os-windows",
        "Windows Server",
        "Operating system",
        "header:server",
        r"\(win(?:32|64)\)|microsoft-iis",
        "Medium",
    ),
    _r("html-react", "React", "Framework", "html", r"data-reactroot", "Low"),
    _r(
        "js-jquery",
        "jQuery",
        "JavaScript library",
        "script_url",
        rf"/jquery(?:/|[.-]){V}?(?:[./]|/jquery)",
        "Medium",
    ),
    _r(
        "js-cookieconsent",
        "Cookie Consent",
        "JavaScript library",
        "script_url",
        rf"/cookieconsent2?/(?:{V})?",
        "Medium",
    ),
    _r("js-bootstrap", "Bootstrap", "JavaScript library", "script_url", rf"/bootstrap(?:/|[.-]){V}", "Medium"),
    _r(
        "js-ga",
        "Google Analytics",
        "Analytics",
        "script_url",
        r"google-analytics\.com|googletagmanager\.com",
        "Medium",
    ),
]


@dataclass
class PageSignals:
    headers: dict[str, str] = field(default_factory=dict)
    html: str = ""
    body: str = ""
    script_urls: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Match:
    product: str
    category: str
    version: str
    version_status: str
    rule_id: str
    confidence: str
    raw: str


def _sources(rule: Rule, page: PageSignals) -> list[str]:
    if rule.where.startswith("header:"):
        value = page.headers.get(rule.where.split(":", 1)[1])
        return [value] if value else []
    if rule.where == "script_url":
        return page.script_urls
    return [page.html if rule.where == "html" else page.body]


def fingerprint(page: PageSignals) -> list[Match]:
    found: dict[tuple[str, str], Match] = {}
    for rule in RULES:
        for text in _sources(rule, page):
            hit = rule.pattern.search(text)
            if not hit:
                continue
            version = (hit.group(1) or "") if hit.groups() else ""
            status = "range" if version[:1] in "^~" and version else "exact" if version else "version_unknown"
            match = Match(rule.product, rule.category, version, status, rule.id, rule.confidence, hit.group()[:200])
            found.setdefault((rule.id, version), match)
    return list(found.values())
