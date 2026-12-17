"""Pure parsers for untrusted collected content. Nothing here performs I/O or executes content."""

import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

_PLACEHOLDER = re.compile(r"\$\{[^}]{0,200}\}")
_JS_PATH = re.compile(r"""["'`](/(?:api|rest|graphql|b2b|v\d+|services?|soap)(?:/[^"'`\s<>\\]{0,200})?)["'`?]""")
_JS_SPEC = re.compile(r"""["'`](/[\w./-]*(?:openapi|swagger|api-docs)[\w./-]*)["'`]""", re.I)
_VERSION = re.compile(r"/(v\d+(?:\.\d+)?)(?:/|$)", re.I)
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


@dataclass
class Page:
    title: str = ""
    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    unprotected_scripts: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    forms: list[tuple[str, str, list[str]]] = field(default_factory=list)  # method, action, field names
    text: str = ""


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.page = Page()
        self._stack: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        if tag in ("title", "script", "style"):
            self._stack.append(tag)
        if tag == "a" and a.get("href"):
            self.page.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.page.scripts.append(a["src"])
            if not a.get("integrity"):
                self.page.unprotected_scripts.append(a["src"])
        elif tag in ("img", "iframe", "link") and (a.get("src") or a.get("href")):
            self.page.resources.append(a.get("src") or a["href"])
        elif tag == "form":
            self.page.forms.append((a.get("method", "get").upper(), a.get("action", ""), []))
        elif tag in ("input", "select", "textarea") and self.page.forms and a.get("name"):
            self.page.forms[-1][2].append(a["name"][:80])

    def handle_endtag(self, tag: str) -> None:
        if self._stack and self._stack[-1] == tag:
            self._stack.pop()

    def handle_data(self, data: str) -> None:
        if self._stack and self._stack[-1] == "title":
            self.page.title = (self.page.title + data).strip()[:300]
        elif not self._stack and len(self.page.text) < 5000:
            self.page.text += " " + data.strip()


def parse_html(html: str) -> Page:
    parser = _PageParser()
    parser.feed(html)
    return parser.page


def resolve(base: str, reference: str) -> str | None:
    """Absolute http(s) URL without fragment, or None for mailto:, javascript:, data: and bad input."""
    try:
        absolute = urljoin(base, reference.strip())
        parts = urlsplit(absolute)
    except ValueError:
        return None
    return absolute.split("#", 1)[0] if parts.scheme in ("http", "https") and parts.netloc else None


def extract_js_paths(source: str) -> list[str]:
    """API-looking string literals. These are inferred routes, not proof that a route exists."""
    paths = {p.split("?", 1)[0] for p in _JS_PATH.findall(_PLACEHOLDER.sub("{param}", source))}
    return sorted(p.rstrip("/") or "/" for p in paths if "//" not in p)


def extract_spec_paths(source: str) -> list[str]:
    return sorted(set(_JS_SPEC.findall(source)))


def api_type_of(path: str, content_type: str = "") -> str:
    lowered = path.lower()
    if "graphql" in lowered:
        return "GraphQL"
    if "wsdl" in lowered or "/soap" in lowered or "soap+xml" in content_type:
        return "SOAP"
    if re.match(r"^/(api|rest|v\d)", lowered) or "json" in content_type:
        return "REST"
    return "unknown"


def api_version_of(path: str) -> str:
    hit = _VERSION.search(path)
    return hit.group(1) if hit else ""


class SpecError(ValueError):
    """The document is not a usable OpenAPI or Swagger JSON specification."""


def parse_openapi(document: str) -> list[dict[str, Any]]:
    try:
        spec = json.loads(document)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise SpecError("Specification is not valid JSON") from exc
    if not isinstance(spec, dict) or not ("openapi" in spec or "swagger" in spec):
        raise SpecError("Document has no openapi or swagger field")
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        raise SpecError("Specification has no paths object")
    base = spec.get("basePath") if isinstance(spec.get("basePath"), str) else ""
    servers = spec.get("servers")
    if not base and isinstance(servers, list) and servers and isinstance(servers[0], dict):
        base = urlsplit(str(servers[0].get("url", ""))).path
    version = str((spec.get("info") or {}).get("version", ""))[:30]
    global_security = bool(spec.get("security"))
    out = []
    for path, item in list(paths.items())[:1000]:
        if not isinstance(item, dict) or not str(path).startswith("/"):
            continue
        for method, op in item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            secured = bool(op["security"]) if "security" in op else global_security
            names = [str(p["name"])[:80] for p in op.get("parameters", []) if isinstance(p, dict) and "name" in p]
            out.append(
                {
                    "method": method.upper(),
                    "path": (str(base).rstrip("/") + str(path))[:1000],
                    "parameters": sorted(set(names)),
                    "version": version,
                    "authentication": "documented" if secured else "not_documented",
                }
            )
    return out


def embedded_swagger(source: str) -> str:
    """Return the JSON that swagger-ui-express embeds in swagger-ui-init.js, or an empty string."""
    marker = source.find('"swaggerDoc"')
    start = source.find("{", marker)
    if marker < 0 or start < 0:
        return ""
    try:
        document, _ = json.JSONDecoder().raw_decode(source[start:])
    except (json.JSONDecodeError, RecursionError):
        return ""
    return json.dumps(document)
