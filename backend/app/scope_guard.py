"""ScopeGuard: the only component that may say yes to a network request. Default is deny.

Collectors receive a `Decision` carrying the exact IP that was checked and must connect to that IP,
so a second DNS answer (rebinding) cannot move an approved request somewhere else.
"""

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from .config import get_settings
from .models import Scope
from .normalise import InvalidTarget, IPAddress, ParsedUrl, host_matches, parse_ip, parse_url

SCOPE_TYPES = ("LAB", "PUBLIC_SEED", "PASSIVE_ONLY", "AUTHORISED_LOW_IMPACT", "AUTHORISED_ACTIVE_TEST")
NO_TRAFFIC_SCOPES = {"PUBLIC_SEED", "PASSIVE_ONLY"}
AUTHORISED_SCOPES = {"AUTHORISED_LOW_IMPACT", "AUTHORISED_ACTIVE_TEST"}

LOW_IMPACT = ("http_metadata", "crawl", "js_parse", "api_spec")
# Runs when the scope allows it, a resolver is configured and the host is a name.
OPTIONAL = ("dns_lookup",)
ACTIVE = ("endpoint_verification",)
CATEGORIES = LOW_IMPACT + OPTIONAL + ACTIVE
PROFILES: dict[str, tuple[str, ...]] = {
    "PASSIVE_ONLY": (),
    "LOW_IMPACT_DISCOVERY": LOW_IMPACT,
    "LAB_ACTIVE_TEST": LOW_IMPACT + ACTIVE,
}

METADATA_IPS = {ipaddress.ip_address(ip) for ip in ("169.254.169.254", "100.100.100.200", "fd00:ec2::254")}
METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data"}

# Non-lab assessment needs the written-approval workflow (P3-J), which does not exist yet.
AUTHORISED_ASSESSMENT_AVAILABLE = False

Resolver = Callable[[str, int], list[str]]


def system_resolver(host: str, port: int) -> list[str]:
    return sorted({str(info[4][0]) for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str
    reason: str
    target: ParsedUrl | None = None
    pinned_ip: str | None = None


def deny(code: str, reason: str) -> Decision:
    return Decision(False, code, reason)


def _in_window(now: datetime, start: str, end: str) -> bool:
    if not start or not end:
        return True
    clock = now.strftime("%H:%M")
    return start <= clock < end if start <= end else (clock >= start or clock < end)


def check_scope_state(scope: Scope, now: datetime, emergency_stop: bool) -> Decision:
    """Is this scope allowed to produce any traffic at all right now?"""
    if get_settings().hosted:
        return deny("HOSTED_ENVIRONMENT", "Scanning is only available on the local machine")
    if emergency_stop:
        return deny("EMERGENCY_STOP", "The global emergency stop is engaged")
    if scope.kill_switch:
        return deny("SCOPE_KILL_SWITCH", "The kill switch for this scope is engaged")
    if scope.status != "active":
        return deny("SCOPE_NOT_ACTIVE", f"The scope is {scope.status}")
    if scope.scope_type in NO_TRAFFIC_SCOPES:
        return deny("PASSIVE_SCOPE", "This scope holds public or passive records and never permits traffic")
    if scope.scope_type not in SCOPE_TYPES:
        return deny("SCOPE_NOT_ACTIVE", "Unknown scope type")
    if scope.scope_type in AUTHORISED_SCOPES and not AUTHORISED_ASSESSMENT_AVAILABLE:
        return deny("ASSESSMENT_DISABLED", "Assessment outside the local lab is disabled in this release")
    if not scope.authorisation_reference:
        return deny("APPROVAL_MISSING", "The scope has no authorisation reference")
    if now < scope.starts_at:
        return deny("APPROVAL_NOT_STARTED", "The approval period has not started")
    if now >= scope.expires_at:
        return deny("APPROVAL_EXPIRED", "The approval has expired")
    if not _in_window(now, scope.window_start, scope.window_end):
        return deny("OUTSIDE_WINDOW", "The current time is outside the approved window")
    return Decision(True, "OK", "Scope is active")


def check_profile(scope: Scope, profile: str) -> Decision:
    if profile not in PROFILES:
        return deny("UNKNOWN_PROFILE", "The scan profile does not exist")
    if profile == "PASSIVE_ONLY":
        return deny("PASSIVE_PROFILE", "Passive records are added through Seed import, which sends no traffic")
    if profile == "LAB_ACTIVE_TEST" and scope.scope_type != "LAB":
        return deny("LAB_ONLY_PROFILE", "Active testing is restricted to the local lab")
    missing = [c for c in PROFILES[profile] if c not in scope.allowed_categories]
    if missing:
        return deny("CATEGORY_NOT_APPROVED", "Scope does not approve: " + ", ".join(missing))
    return Decision(True, "OK", "Profile is permitted")


def is_lab_address(ip: IPAddress) -> bool:
    """Loopback or RFC1918/ULA only, and never a metadata or link-local address."""
    return (
        (ip.is_loopback or ip.is_private)
        and ip not in METADATA_IPS
        and not (ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)
    )


def check_address(scope: Scope, ip: IPAddress) -> Decision:
    if ip in METADATA_IPS:
        return deny("METADATA_ADDRESS", "Cloud metadata addresses are always blocked")
    approved = any(ip in ipaddress.ip_network(net, strict=False) for net in scope.approved_ips)
    if scope.scope_type == "LAB":
        if not is_lab_address(ip):
            return deny("NOT_A_LAB_ADDRESS", "Lab scopes may only reach loopback or private addresses")
        if not approved:
            return deny("IP_NOT_APPROVED", "The resolved address is not an approved lab address")
    else:
        if not ip.is_global or ip.is_multicast:
            return deny("SPECIAL_ADDRESS", "Private, loopback and reserved addresses are blocked")
        if scope.approved_ips and not approved:
            return deny("IP_NOT_APPROVED", "The resolved address is not in the approved ranges")
    return Decision(True, "OK", "Address is permitted")


def _path_under(path: str, prefix: str) -> bool:
    prefix = prefix.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


def check_request(
    scope: Scope,
    url: str,
    *,
    method: str,
    category: str,
    now: datetime,
    emergency_stop: bool = False,
    resolver: Resolver = system_resolver,
) -> Decision:
    """Full check, run immediately before every request and for every redirect hop."""
    state = check_scope_state(scope, now, emergency_stop)
    if not state.allowed:
        return state
    if category not in CATEGORIES or category not in scope.allowed_categories:
        return deny("CATEGORY_NOT_APPROVED", f"Check category {category!r} is not approved")
    if category in ACTIVE and scope.scope_type != "LAB":
        return deny("LAB_ONLY_CATEGORY", "Active checks are restricted to the local lab")
    if method.upper() not in scope.allowed_methods:
        return deny("METHOD_NOT_APPROVED", f"Method {method.upper()} is not approved")
    try:
        target = parse_url(url)
    except InvalidTarget as exc:
        return deny("INVALID_URL", str(exc))
    if target.host in METADATA_HOSTS:
        return deny("METADATA_ADDRESS", "Cloud metadata hosts are always blocked")
    if not any(host_matches(target.host, h["host"], h.get("include_subdomains", False)) for h in scope.hosts):
        return deny("HOST_NOT_IN_SCOPE", "The host is not in the approved scope")
    if target.port not in scope.ports:
        return deny("PORT_NOT_APPROVED", f"Port {target.port} is not approved")
    if scope.url_prefixes and not any(_path_under(target.path, p) for p in scope.url_prefixes):
        return deny("PATH_NOT_APPROVED", "The path is outside the approved URL prefixes")
    if any(_path_under(target.path, p) for p in scope.prohibited_paths):
        return deny("PATH_PROHIBITED", "The path is explicitly prohibited")

    literal = parse_ip(target.host)
    try:
        addresses = [str(literal)] if literal else resolver(target.host, target.port)
    except OSError:
        return deny("DNS_FAILURE", "The host could not be resolved")
    if not addresses:
        return deny("DNS_FAILURE", "The host has no addresses")
    for address in addresses:
        ip = parse_ip(address)
        if ip is None:
            return deny("DNS_FAILURE", "The resolver returned an invalid address")
        verdict = check_address(scope, ip)
        if not verdict.allowed:
            return verdict
    return Decision(True, "OK", "Request is within the approved scope", target, addresses[0])
