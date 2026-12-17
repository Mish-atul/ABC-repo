"""DNS observations for names inside an approved scope. Aliases that leave the scope are recorded only."""

from dataclasses import dataclass, field

import dns.exception
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype

from ..models import Scope
from ..normalise import InvalidTarget, host_matches, normalise_host, parse_ip
from ..scope_guard import Decision, deny

TYPES = ("A", "AAAA", "MX", "NS")


@dataclass
class DnsResult:
    name: str
    status: str = "NOERROR"
    records: dict[str, list[str]] = field(default_factory=dict)
    cname: list[str] = field(default_factory=list)

    @property
    def resolves(self) -> bool:
        return bool(self.records.get("A") or self.records.get("AAAA"))


def check_name(scope: Scope, name: str) -> Decision:
    """The caller has already checked the scope's state, dates and kill switches."""
    if "dns_lookup" not in scope.allowed_categories:
        return deny("CATEGORY_NOT_APPROVED", "DNS lookups are not approved for this scope")
    if parse_ip(name):
        return deny("NOT_A_NAME", "An IP address has no DNS records to look up")
    if not any(host_matches(name, h["host"], h.get("include_subdomains", False)) for h in scope.hosts):
        return deny("HOST_NOT_IN_SCOPE", "The name is not in the approved scope")
    return Decision(True, "OK", "Name is within the approved scope")


def lookup(name: str, record_type: str, server: str, result: DnsResult, timeout: float = 3) -> None:
    """Ask one configured resolver one question and add the answer to `result`."""
    host, _, port = server.rpartition(":")
    query = dns.message.make_query(name, record_type)
    try:
        answer = dns.query.udp_with_fallback(query, host, timeout=timeout, port=int(port))[0]
    except (dns.exception.DNSException, OSError) as exc:
        result.status = type(exc).__name__
        return
    status = dns.rcode.to_text(answer.rcode())
    if status != "NOERROR":
        result.status = status
    for rrset in answer.answer:
        kind = dns.rdatatype.to_text(rrset.rdtype)
        for item in rrset:
            try:
                if kind == "CNAME":
                    target = normalise_host(item.target.to_text())
                    if target not in result.cname:
                        result.cname.append(target)
                elif kind == record_type:
                    raw = item.exchange if kind == "MX" else item.target if kind == "NS" else item.address
                    value = normalise_host(raw.to_text() if hasattr(raw, "to_text") else str(raw))
                    result.records.setdefault(kind, [])
                    if value not in result.records[kind]:
                        result.records[kind].append(value)
            except InvalidTarget:
                continue
