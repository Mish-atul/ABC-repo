from datetime import UTC, datetime, timedelta

import pytest

from app import scope_guard as sg
from app.models import Scope

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def make(**kw):
    values = {
        "scope_type": "LAB", "hosts": [{"host": "127.0.0.1"}, {"host": "lab.test", "include_subdomains": True}],
        "approved_ips": ["127.0.0.1/32", "172.20.0.0/24"], "ports": [3000], "url_prefixes": [],
        "prohibited_paths": ["/admin"], "allowed_methods": ["GET"], "allowed_categories": list(sg.CATEGORIES),
        "window_start": "", "window_end": "", "starts_at": NOW - timedelta(days=1),
        "expires_at": NOW + timedelta(days=1), "authorisation_reference": "LAB-1", "status": "active",
        "kill_switch": False,
    }  # fmt: skip
    return Scope(**(values | kw))


def code(url="http://127.0.0.1:3000/", scope=None, answers=("127.0.0.1",), **kw):
    args = {"method": "GET", "category": "crawl", "now": NOW, "resolver": lambda h, p: list(answers)} | kw
    return sg.check_request(scope or make(), url, **args).code


def test_exact_lab_host_allowed_and_pinned():
    decision = sg.check_request(
        make(), "http://lab.test:3000/a", method="GET", category="crawl", now=NOW,
        resolver=lambda h, p: ["172.20.0.5"],
    )  # fmt: skip
    assert decision.allowed and decision.pinned_ip == "172.20.0.5"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://www.lab.test:3000/", "OK"),
        ("http://lab.test.evil.test:3000/", "HOST_NOT_IN_SCOPE"),
        ("http://evillab.test:3000/", "HOST_NOT_IN_SCOPE"),
        ("http://au.bank.in:3000/", "HOST_NOT_IN_SCOPE"),
        ("http://127.0.0.1:22/", "PORT_NOT_APPROVED"),
        ("http://127.0.0.1:3000@evil.test/", "INVALID_URL"),
        ("http://127.0.0.1%2eevil.test:3000/", "INVALID_URL"),
        ("http://2130706433:3000/", "INVALID_URL"),
        ("http://127.0.0.1:3000/admin/users", "PATH_PROHIBITED"),
        ("http://127.0.0.1:3000/x/%2e%2e/admin", "PATH_PROHIBITED"),
        ("http://127.0.0.1:3000/administrator", "OK"),
        ("http://169.254.169.254/latest/meta-data", "HOST_NOT_IN_SCOPE"),
        ("http://metadata.google.internal/", "METADATA_ADDRESS"),
        ("file:///etc/passwd", "INVALID_URL"),
    ],
)
def test_url_decisions(url, expected):
    assert code(url) == expected


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("169.254.169.254", "METADATA_ADDRESS"),
        ("::ffff:169.254.169.254", "METADATA_ADDRESS"),
        ("fd00:ec2::254", "METADATA_ADDRESS"),
        ("93.184.216.34", "NOT_A_LAB_ADDRESS"),
        ("0.0.0.0", "NOT_A_LAB_ADDRESS"),
        ("224.0.0.1", "NOT_A_LAB_ADDRESS"),
        ("10.0.0.1", "IP_NOT_APPROVED"),
    ],
)
def test_lab_name_resolving_elsewhere_is_blocked(address, expected):
    assert code("http://lab.test:3000/", answers=[address]) == expected
    # One bad answer among good ones is enough to refuse.
    assert code("http://lab.test:3000/", answers=["127.0.0.1", address]) == expected


def test_metadata_is_blocked_even_when_scope_lists_it():
    scope = make(hosts=[{"host": "169.254.169.254"}], approved_ips=["169.254.0.0/16"])
    assert code("http://169.254.169.254:3000/", scope) == "METADATA_ADDRESS"


def test_dns_failures_deny():
    def broken(host, port):
        raise OSError

    assert code("http://lab.test:3000/", resolver=broken) == "DNS_FAILURE"
    assert code("http://lab.test:3000/", answers=[]) == "DNS_FAILURE"


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"expires_at": NOW}, "APPROVAL_EXPIRED"),
        ({"starts_at": NOW + timedelta(minutes=1)}, "APPROVAL_NOT_STARTED"),
        ({"kill_switch": True}, "SCOPE_KILL_SWITCH"),
        ({"status": "revoked"}, "SCOPE_NOT_ACTIVE"),
        ({"authorisation_reference": ""}, "APPROVAL_MISSING"),
        ({"scope_type": "PUBLIC_SEED"}, "PASSIVE_SCOPE"),
        ({"scope_type": "PASSIVE_ONLY"}, "PASSIVE_SCOPE"),
        ({"scope_type": "AUTHORISED_LOW_IMPACT"}, "ASSESSMENT_DISABLED"),
        ({"scope_type": "AUTHORISED_ACTIVE_TEST"}, "ASSESSMENT_DISABLED"),
        ({"window_start": "13:00", "window_end": "14:00"}, "OUTSIDE_WINDOW"),
        ({"window_start": "22:00", "window_end": "12:01"}, "OK"),
        ({"allowed_categories": ["js_parse"]}, "CATEGORY_NOT_APPROVED"),
        ({"url_prefixes": ["/app"]}, "PATH_NOT_APPROVED"),
    ],
)
def test_scope_state(change, expected):
    assert code(scope=make(**change)) == expected


def test_method_and_emergency_stop():
    assert code(method="POST") == "METHOD_NOT_APPROVED"
    assert code(emergency_stop=True) == "EMERGENCY_STOP"


def test_future_authorised_scope_rules(monkeypatch):
    """The non-lab address rules are verified now, although the feature stays disabled."""
    monkeypatch.setattr(sg, "AUTHORISED_ASSESSMENT_AVAILABLE", True)
    scope = make(scope_type="AUTHORISED_LOW_IMPACT", hosts=[{"host": "approved.example"}], approved_ips=[])
    url = "http://approved.example:3000/"
    assert code(url, scope, answers=["93.184.216.34"]) == "OK"
    for private in ("127.0.0.1", "10.1.1.1", "192.168.0.1", "::1", "169.254.1.1"):
        assert code(url, scope, answers=[private]) == "SPECIAL_ADDRESS"
    assert code(url, scope, answers=["169.254.169.254"]) == "METADATA_ADDRESS"
    assert (
        code(url, scope, answers=["93.184.216.34"], category="endpoint_verification") == "LAB_ONLY_CATEGORY"
    )
    assert sg.check_profile(scope, "LAB_ACTIVE_TEST").code == "LAB_ONLY_PROFILE"


def test_profiles():
    assert sg.check_profile(make(), "FULL_SCAN").code == "UNKNOWN_PROFILE"
    assert sg.check_profile(make(), "PASSIVE_ONLY").code == "PASSIVE_PROFILE"
    assert sg.check_profile(make(), "LAB_ACTIVE_TEST").allowed
