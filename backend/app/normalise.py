"""Strict host, URL and path canonicalisation. Ambiguous input is rejected, not repaired."""

import ipaddress
import posixpath
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, unquote, urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DEFAULT_PORTS = {"http": 80, "https": 443}
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_NUMERIC_HOST = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+))*\.?$")
_ID_SEGMENT = re.compile(r"^(\d+|[0-9a-f]{24,}|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})$", re.I)


class InvalidTarget(ValueError):
    """The host or URL is malformed or ambiguous."""


@dataclass(frozen=True)
class ParsedUrl:
    scheme: str
    host: str
    port: int
    path: str
    query: str

    @property
    def origin(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        suffix = "" if self.port == DEFAULT_PORTS[self.scheme] else f":{self.port}"
        return f"{self.scheme}://{host}{suffix}"

    @property
    def url(self) -> str:
        return self.origin + self.path + (f"?{self.query}" if self.query else "")


def parse_ip(value: str) -> IPAddress | None:
    try:
        ip = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped or ip


def normalise_host(value: str) -> str:
    host = value.strip().lower().removesuffix(".")
    ip = parse_ip(host)
    if ip is not None:
        return str(ip)
    # "2130706433", "0x7f.1" and "0177.0.0.1" are IP addresses to some resolvers and names to others.
    if not host or _NUMERIC_HOST.match(host):
        raise InvalidTarget("Host is empty or an ambiguous numeric address")
    try:
        host = host.encode("ascii").decode()
    except UnicodeEncodeError:
        try:
            host = host.encode("idna").decode()
        except UnicodeError as exc:
            raise InvalidTarget("Host is not a valid internationalised name") from exc
    if len(host) > 253 or not all(_LABEL.match(label) for label in host.split(".")):
        raise InvalidTarget("Host contains invalid characters")
    return host


def host_matches(host: str, allowed: str, include_subdomains: bool) -> bool:
    """Label-boundary match: example.com.evil.test and notexample.com never match example.com."""
    if host == allowed:
        return True
    return include_subdomains and parse_ip(allowed) is None and host.endswith("." + allowed)


def normalise_path(path: str) -> str:
    decoded = path
    for _ in range(3):
        step = unquote(decoded)
        if step == decoded:
            break
        decoded = step
    else:
        raise InvalidTarget("Path is encoded too many times")
    if "\\" in decoded or any(ord(c) < 32 for c in decoded):
        raise InvalidTarget("Path contains control characters or backslashes")
    clean = posixpath.normpath("/" + decoded.lstrip("/"))
    if decoded.endswith("/") and clean != "/":
        clean += "/"
    return quote(clean, safe="/:@!$&'()*+,;=~-._{}")


def parse_url(value: str) -> ParsedUrl:
    if not value or len(value) > 2000:
        raise InvalidTarget("URL is empty or too long")
    if "\\" in value or any(c.isspace() or ord(c) < 32 for c in value):
        raise InvalidTarget("URL contains whitespace, control characters or backslashes")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise InvalidTarget("URL could not be parsed") from exc
    if parts.scheme not in DEFAULT_PORTS:
        raise InvalidTarget("Only http and https are supported")
    if "@" in parts.netloc:
        raise InvalidTarget("URLs containing user information are rejected")
    if "%" in parts.netloc:
        raise InvalidTarget("Encoded or scoped hosts are rejected")
    if not parts.hostname or port == 0:
        raise InvalidTarget("URL has no valid host or port")
    return ParsedUrl(
        parts.scheme,
        normalise_host(parts.hostname),
        port or DEFAULT_PORTS[parts.scheme],
        normalise_path(parts.path or "/"),
        parts.query,
    )


def path_template(path: str) -> str:
    """Collapse identifiers so /users/17 and /users/18 are one endpoint."""
    return "/".join("{id}" if _ID_SEGMENT.match(seg) else seg for seg in path.split("/"))


def parameter_names(query: str) -> list[str]:
    return sorted({name[:80] for name, _ in parse_qsl(query, keep_blank_values=True)})


def redact_url(value: str) -> str:
    """Keep parameter names, drop every value and fragment."""
    parts = urlsplit(value)
    names = parameter_names(parts.query)
    base = f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}" if parts.netloc else parts.path
    return base + ("?" + "&".join(f"{n}=[redacted]" for n in names) if names else "")
