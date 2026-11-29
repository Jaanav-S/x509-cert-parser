from datetime import datetime, timezone

import pytest

import x509parse as xp

# Generated with: openssl req -x509 -newkey rsa:2048 -sha256 -subj "/C=IN/O=Example Test Org/CN=example.test"
#   -addext "subjectAltName=DNS:example.test,DNS:*.example.test,IP:192.0.2.1" (plus basicConstraints,
#   keyUsage and extendedKeyUsage) -not_before 20260101000000Z -not_after 20280101000000Z
PEM = """
-----BEGIN CERTIFICATE-----
MIIDsjCCApqgAwIBAgIUY3wLgk4EqF9gp2McxGjaqHQnhzUwDQYJKoZIhvcNAQEL
BQAwPzELMAkGA1UEBhMCSU4xGTAXBgNVBAoMEEV4YW1wbGUgVGVzdCBPcmcxFTAT
BgNVBAMMDGV4YW1wbGUudGVzdDAeFw0yNjAxMDEwMDAwMDBaFw0yODAxMDEwMDAw
MDBaMD8xCzAJBgNVBAYTAklOMRkwFwYDVQQKDBBFeGFtcGxlIFRlc3QgT3JnMRUw
EwYDVQQDDAxleGFtcGxlLnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQCkQaO8s2tPkGtQeAoAkamaudhVnZXIpTrg1dN1AboiRdj4Z4TYqYl9nyml
YimbEz2hMXYG1A3pdcZxiBGG9axUoiu6Dy/lHvz1h1AQi32Gry40oiUeiVFWQWjm
w8b+ykY26a0nS8ZiX36zmnjQUETH6Cpj//UkMovVIdfPOohFfO+MIJ8LrfSqVJFV
7gJltvfYLjA/8y1gaTunvZsiMDCJ8YlYhxvTuHptKzFcN9JO80NZ3Ma5uXW3YAgB
sKu/ZGB57+bxsA5CGc+7r6E45Z8jnaKUvhKf3KsuLXhDufrF3XenAixj6Yc+Eu0J
PFIMp9LzGK2UAGdGASN2qSsT0Q7fAgMBAAGjgaUwgaIwHQYDVR0OBBYEFEMJxJUO
/wmedqJ6Fn+GntSbHq7uMB8GA1UdIwQYMBaAFEMJxJUO/wmedqJ6Fn+GntSbHq7u
MC0GA1UdEQQmMCSCDGV4YW1wbGUudGVzdIIOKi5leGFtcGxlLnRlc3SHBMAAAgEw
DAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUH
AwEwDQYJKoZIhvcNAQELBQADggEBAEsgGWlot54D/XZiGbAbDsYU3FEKn6vvEaJd
rLu7xfGPvc4rtZIJezAs4eH6XwOPIivib/LpNYyz89LCGpayEoVKewOntICmY9WB
0aXYZzXdCXx9SRIa4iQSoCKF8kQEwyX64YNqY4Ggth87AS3ShxP3sT9iMqQ1CF8l
0SyGSVeqN80DGJfdvx2xSiDxKJEtCxpULJbvDXEj9KiZO+aATOUBda6m4qeDpB1g
2Gz7EUXRJXP8Ql4FnxVyfh7cE1Clsr8JqQmwjNtypsMSg5K/ouM0VH9oK4DvSi9Z
HgSs+pxAcdbG2tMOYkfQC3hDKCfwiICsLJrvaIK98ibGoprY4Ig=
-----END CERTIFICATE-----
"""

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)


def load():
    return xp.parse_certificate(xp.pem_to_der(PEM))


def test_basic_fields():
    c = load()
    assert c.version == 3
    assert c.serial == 0x637C0B824E04A85F60A7631CC468DAA874278735
    assert c.signature_algorithm == "sha256WithRSAEncryption"
    assert c.format_name(c.subject) == "CN=example.test, O=Example Test Org, C=IN"


def test_validity():
    c = load()
    assert c.not_before == datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert c.not_after == datetime(2028, 1, 1, tzinfo=timezone.utc)


def test_public_key():
    c = load()
    assert (c.key_type, c.key_bits) == ("RSA", 2048)


def test_extensions():
    c = load()
    assert c.dns_names == ["example.test", "*.example.test"]
    assert c.ip_addresses == ["192.0.2.1"]
    assert not c.is_ca
    assert c.key_usage == ["digitalSignature", "keyEncipherment"]
    assert c.ext_key_usage == ["serverAuth"]


def test_checks_flag_self_signed_and_long_validity():
    problems = xp.check(load(), now=NOW)
    assert "certificate is self-signed" in problems
    assert any("exceeds 398" in p for p in problems)
    assert xp.check(load(), now=datetime(2029, 1, 1, tzinfo=timezone.utc))[0] == "certificate has expired"


def test_hostname_checks():
    c = load()
    assert not any("not covered" in p for p in xp.check(c, "api.example.test", now=NOW))
    assert any("not covered" in p for p in xp.check(c, "a.b.example.test", now=NOW))
    assert not any("not covered" in p for p in xp.check(c, "192.0.2.1", now=NOW))


def test_wildcard_rules():
    assert xp.hostname_matches("*.example.test", "www.example.test")
    assert not xp.hostname_matches("*.example.test", "example.test")
    assert not xp.hostname_matches("*.com", "evil.com")
    assert xp.hostname_matches("Example.Test.", "example.test")


def test_der_primitives():
    assert xp.decode_oid(bytes.fromhex("2a864886f70d01010b")) == "1.2.840.113549.1.1.11"
    tlv, end = xp.read_tlv(bytes.fromhex("0482010100") + bytes(256))
    assert tlv.tag == 4 and len(tlv.value) == 257 and end == 261


def test_truncated_data_rejected():
    with pytest.raises(xp.DERError):
        xp.read_tlv(bytes.fromhex("3010020101"))
    with pytest.raises(xp.DERError):
        xp.pem_to_der("not a certificate")
