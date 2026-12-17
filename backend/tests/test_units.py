import pytest

from app.api.listing import to_csv
from app.discovery import parsers
from app.discovery.environment import classify_environment
from app.discovery.fingerprint import PageSignals, fingerprint
from app.discovery.snapshots import diff_states
from app.normalise import (
    InvalidTarget,
    host_matches,
    normalise_host,
    normalise_path,
    parse_url,
    path_template,
    redact_url,
)
from app.redaction import redact


@pytest.mark.parametrize(
    ("host", "allowed", "subs", "expected"),
    [
        ("example.com", "example.com", False, True),
        ("a.example.com", "example.com", False, False),
        ("a.example.com", "example.com", True, True),
        ("example.com.evil.test", "example.com", True, False),
        ("notexample.com", "example.com", True, False),
        ("1.127.0.0.1", "127.0.0.1", True, False),
    ],
)
def test_host_match_respects_label_boundaries(host, allowed, subs, expected):
    assert host_matches(host, allowed, subs) is expected


@pytest.mark.parametrize(
    "host", ["2130706433", "0x7f000001", "0177.0.0.1", "127.1", "", "a b", "-x.com", "a..b"]
)
def test_ambiguous_hosts_rejected(host):
    with pytest.raises(InvalidTarget):
        normalise_host(host)


def test_host_canonical_forms():
    assert normalise_host("EXAMPLE.com.") == "example.com"
    assert normalise_host("bücher.example") == "xn--bcher-kva.example"
    assert normalise_host("[::ffff:127.0.0.1]") == "127.0.0.1"
    assert normalise_host("2001:0DB8:0:0:0:0:0:1") == "2001:db8::1"


@pytest.mark.parametrize(
    "url",
    [
        "ftp://a.test/", "javascript:alert(1)", "http://user:pw@a.test/", "http://a.test\\@b.test/",
        "http://a%2etest/", "http://a.test:0/", "http://a.test:99999/", "http:///x", "http://a.test/\n",
        "//a.test/", "http://a.test/%25252525252e",
    ],
)  # fmt: skip
def test_unsafe_urls_rejected(url):
    with pytest.raises(InvalidTarget):
        parse_url(url)


def test_paths_are_decoded_before_comparison():
    assert normalise_path("/a/%2e%2e/admin") == "/admin"
    assert normalise_path("/a/%252e%252e/admin") == "/admin"
    assert parse_url("http://a.test//evil.test/x").path == "/evil.test/x"


def test_url_redaction_keeps_names_only():
    assert (
        redact_url("http://a.test/p?token=abc&id=7#frag") == "http://a.test/p?id=[redacted]&token=[redacted]"
    )
    assert path_template("/users/17/orders/550e8400-e29b-41d4-a716-446655440000") == "/users/{id}/orders/{id}"
    assert path_template("/api/v2/x") == "/api/v2/x"


@pytest.mark.parametrize(
    "secret",
    [
        "Set-Cookie: sid=s3cr3tvalue", "Authorization: Basic dXNlcjpwYXNz", '"password": "s3cr3tvalue"',
        "api_key=s3cr3tvalue", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.s3cr3tvalue", "AKIAIOSFODNN7EXAMPLE",
        "Bearer s3cr3tvalue123", "person@example.com", "4111 1111 1111 1111", "ABCDE1234F",
        "-----BEGIN RSA PRIVATE KEY-----\ns3cr3tvalue\n-----END RSA PRIVATE KEY-----",
    ],
)  # fmt: skip
def test_secrets_are_redacted(secret):
    clean, hits = redact(f"before\n{secret}\nafter")
    assert hits >= 1 and "before" in clean and "after" in clean
    for leaked in ("s3cr3tvalue", "dXNlcjpwYXNz", "EXAMPLE", "person@", "4111", "ABCDE1234F"):
        assert leaked not in clean


def test_ordinary_text_is_not_redacted():
    text = "Server: nginx/1.25.3 order 1234567890123 tokenised layout"
    assert redact(text) == (text, 0)


def test_fingerprint_versions_are_never_invented():
    found = {
        m.rule_id: m
        for m in fingerprint(PageSignals(headers={"server": "nginx", "x-powered-by": "PHP/8.2.1"}))
    }
    assert (found["hdr-nginx"].version, found["hdr-nginx"].version_status) == ("", "version_unknown")
    assert (found["hdr-php"].version, found["hdr-php"].version_status) == ("8.2.1", "exact")


def test_fingerprint_sources():
    page = PageSignals(
        html='<app-root></app-root><meta name="generator" content="WordPress 6.4.2">',
        body="<h1>Shop (Express ^4.21.0)</h1>",
        script_urls=["https://cdn.example.test/ajax/libs/jquery/2.2.4/jquery.min.js"],
    )
    found = {(m.product, m.version, m.version_status) for m in fingerprint(page)}
    assert ("WordPress", "6.4.2", "exact") in found
    assert ("Express", "^4.21.0", "range") in found
    assert ("jQuery", "2.2.4", "exact") in found
    assert ("Angular", "", "version_unknown") in found
    assert fingerprint(PageSignals(headers={"server": "acme-gateway"}, html="<p>hello</p>")) == []


def test_environment_rules():
    assert classify_environment("www.example.test")["environment"] == "Unknown"
    assert classify_environment("www.example.dev")["signals"] == []
    weak = classify_environment("uat2.example.test")
    assert (weak["environment"], weak["confidence"]) == ("UAT", "Low")
    strong = classify_environment("uat.example.test", "UAT Environment")
    assert (strong["environment"], strong["confidence"]) == ("UAT", "High")
    conflict = classify_environment("dev.example.test", "Production environment")
    assert conflict["environment"] == "Unknown" and len(conflict["signals"]) == 2
    # Tokens match whole labels only: "latest" and "devices" say nothing.
    assert classify_environment("latest.devices.example.com")["signals"] == []


def test_javascript_routes():
    paths = parsers.extract_js_paths(
        'a("/api/users?x=1");b(`/rest/x/${id}/y`);c("/img/logo.png");d("/rest/")'
    )
    assert paths == ["/api/users", "/rest", "/rest/x/{param}/y"]


def test_html_parser_survives_malformed_input():
    page = parsers.parse_html(
        "<title>A<b></title><a href='x'><a href=><form><input name=q><script>var a='<a href=z>'"
    )
    assert page.title.startswith("A") and page.links == ["x"] and page.forms[0][2] == ["q"]
    assert parsers.resolve("http://a.test/", "javascript:alert(1)") is None
    assert parsers.resolve("http://a.test/", "http://[bad") is None


def test_openapi_parsing():
    spec = """{"openapi":"3.0.0","info":{"version":"2.1"},"servers":[{"url":"https://h.test/base"}],
      "security":[{"k":[]}],"paths":{"/a/{id}":{"get":{"parameters":[{"name":"id"}]},
      "post":{"security":[]},"x-note":{}},"bad":{"get":{}}}}"""
    ops = parsers.parse_openapi(spec)
    assert [(o["method"], o["path"], o["authentication"]) for o in ops] == [
        ("GET", "/base/a/{id}", "documented"), ("POST", "/base/a/{id}", "not_documented"),
    ]  # fmt: skip
    for bad in ("not json", "[]", "{}", '{"openapi":"3"}', "[" * 100_000):
        with pytest.raises(parsers.SpecError):
            parsers.parse_openapi(bad)
    embedded = 'var options = {"swaggerDoc": {"openapi":"3.0.0","paths":{}}, "customOptions": {}};'
    assert parsers.parse_openapi(parsers.embedded_swagger(embedded)) == []


def test_diff():
    before = {"endpoints": {"a": {"s": 1}, "b": {"s": 1}}}
    after = {"endpoints": {"a": {"s": 2}, "c": {"s": 1}}}
    assert [(c["key"], c["change"]) for c in diff_states(before, after)] == [
        ("a", "modified"), ("b", "not_seen"), ("c", "added"),
    ]  # fmt: skip
    assert diff_states(before, before) == []


def test_csv_blocks_formula_injection():
    body = to_csv(["h"], [["=cmd()"], ["@x"], ["-1"], ["safe,comma"], [None]])
    assert body.splitlines() == ["h", "'=cmd()", "'@x", "'-1", '"safe,comma"', '""']
