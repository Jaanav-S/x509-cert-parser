"""ASN.1 DER decoding and X.509 certificate parsing."""

import argparse
import base64
import ipaddress
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone

OIDS = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
    "1.2.840.113549.1.1.1": "rsaEncryption", "1.2.840.10045.2.1": "ecPublicKey", "1.3.101.112": "Ed25519",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption", "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption", "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384",
    "2.5.29.17": "subjectAltName", "2.5.29.19": "basicConstraints", "2.5.29.15": "keyUsage",
    "2.5.29.37": "extKeyUsage", "1.3.6.1.5.5.7.3.1": "serverAuth", "1.3.6.1.5.5.7.3.2": "clientAuth",
}
KEY_USAGE_BITS = ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
                  "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"]
MAX_VALIDITY_DAYS = 398


class DERError(ValueError):
    pass


@dataclass
class TLV:
    cls: int          # 0 universal, 1 application, 2 context, 3 private
    constructed: bool
    tag: int
    value: bytes
    raw: bytes

    def children(self):
        return decode_all(self.value)


def read_tlv(data, pos=0):
    """Decode one TLV starting at pos. Returns (TLV, next_pos)."""
    if pos + 2 > len(data):
        raise DERError("truncated header")
    start = pos
    first = data[pos]
    cls, constructed, tag = first >> 6, bool(first & 0x20), first & 0x1F
    pos += 1
    if tag == 0x1F:  # high-tag-number form
        tag = 0
        while True:
            byte = data[pos]
            pos += 1
            tag = (tag << 7) | (byte & 0x7F)
            if not byte & 0x80:
                break
    length = data[pos]
    pos += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4:
            raise DERError("unsupported length encoding")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise DERError("value runs past end of data")
    return TLV(cls, constructed, tag, data[pos:end], data[start:end]), end


def decode_all(data):
    items, pos = [], 0
    while pos < len(data):
        item, pos = read_tlv(data, pos)
        items.append(item)
    return items


def decode_oid(value):
    first = value[0]
    arcs = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    n = 0
    for byte in value[1:]:
        n = (n << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(n)
            n = 0
    return ".".join(map(str, arcs))


def decode_time(tlv):
    text = tlv.value.decode("ascii")
    fmt = "%y%m%d%H%M%SZ" if tlv.tag == 23 else "%Y%m%d%H%M%SZ"
    return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)


def decode_string(tlv):
    return tlv.value.decode("utf-16-be") if tlv.tag == 30 else tlv.value.decode("utf-8", errors="replace")


def decode_name(tlv):
    """RDNSequence -> list of (short name, value), most specific last as encoded."""
    parts = []
    for rdn in tlv.children():
        for attr in rdn.children():
            oid, value = attr.children()
            parts.append((OIDS.get(decode_oid(oid.value), decode_oid(oid.value)), decode_string(value)))
    return parts


def pem_to_der(text):
    match = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", text, re.S)
    if not match:
        raise DERError("no PEM certificate found")
    return base64.b64decode("".join(match.group(1).split()))


@dataclass
class Certificate:
    version: int
    serial: int
    signature_algorithm: str
    issuer: list
    subject: list
    not_before: datetime
    not_after: datetime
    key_type: str
    key_bits: int
    dns_names: list = field(default_factory=list)
    ip_addresses: list = field(default_factory=list)
    is_ca: bool = False
    key_usage: list = field(default_factory=list)
    ext_key_usage: list = field(default_factory=list)

    @staticmethod
    def format_name(name):
        return ", ".join(f"{k}={v}" for k, v in reversed(name))

    @property
    def self_signed(self):
        return self.issuer == self.subject


def parse_public_key(spki):
    alg_seq, bits = spki.children()
    alg = alg_seq.children()
    key_type = OIDS.get(decode_oid(alg[0].value), decode_oid(alg[0].value))
    if key_type == "rsaEncryption":
        rsa = read_tlv(bits.value[1:])[0]  # skip BIT STRING unused-bits byte
        modulus = rsa.children()[0].value.lstrip(b"\0")
        return "RSA", len(modulus) * 8 - (8 - modulus[0].bit_length())
    if key_type == "ecPublicKey":
        curve = OIDS.get(decode_oid(alg[1].value), "unknown curve")
        return f"EC {curve}", {"P-256": 256, "P-384": 384}.get(curve, 0)
    return key_type, 0


def parse_extensions(cert, container):
    for ext in container.children()[0].children():
        parts = ext.children()
        oid = OIDS.get(decode_oid(parts[0].value), decode_oid(parts[0].value))
        inner = read_tlv(parts[-1].value)[0]
        if oid == "subjectAltName":
            for name in inner.children():
                if name.tag == 2:
                    cert.dns_names.append(name.value.decode("ascii"))
                elif name.tag == 7:
                    cert.ip_addresses.append(str(ipaddress.ip_address(name.value)))
        elif oid == "basicConstraints":
            children = inner.children()
            cert.is_ca = bool(children and children[0].tag == 1 and children[0].value != b"\0")
        elif oid == "keyUsage":
            unused, bits = inner.value[0], int.from_bytes(inner.value[1:], "big")
            width = (len(inner.value) - 1) * 8
            cert.key_usage = [n for i, n in enumerate(KEY_USAGE_BITS) if i < width - unused and bits >> (width - 1 - i) & 1]
        elif oid == "extKeyUsage":
            cert.ext_key_usage = [OIDS.get(decode_oid(p.value), decode_oid(p.value)) for p in inner.children()]


def parse_certificate(der):
    cert_seq = read_tlv(der)[0]
    tbs, sig_alg, _sig = cert_seq.children()
    fields = tbs.children()
    version = 1
    if fields[0].cls == 2 and fields[0].tag == 0:
        version = int.from_bytes(fields[0].children()[0].value, "big") + 1
        fields = fields[1:]
    serial, _alg, issuer, validity, subject, spki, *rest = fields
    not_before, not_after = (decode_time(t) for t in validity.children())
    key_type, key_bits = parse_public_key(spki)
    sig_oid = decode_oid(sig_alg.children()[0].value)
    cert = Certificate(version, int.from_bytes(serial.value, "big"), OIDS.get(sig_oid, sig_oid),
                       decode_name(issuer), decode_name(subject), not_before, not_after, key_type, key_bits)
    for item in rest:
        if item.cls == 2 and item.tag == 3:
            parse_extensions(cert, item)
    return cert


def hostname_matches(pattern, host):
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if not pattern.startswith("*."):
        return pattern == host
    suffix = pattern[2:]
    if suffix.count(".") < 1:
        return False  # never allow *.com style wildcards
    head, _, rest = host.partition(".")
    return bool(head) and rest == suffix


def check(cert, host=None, now=None):
    now = now or datetime.now(timezone.utc)
    problems = []
    if now > cert.not_after:
        problems.append("certificate has expired")
    if now < cert.not_before:
        problems.append("certificate is not valid yet")
    if cert.self_signed:
        problems.append("certificate is self-signed")
    if cert.key_type == "RSA" and cert.key_bits < 2048:
        problems.append(f"RSA key is only {cert.key_bits} bits")
    if cert.signature_algorithm.startswith(("sha1", "md5")):
        problems.append(f"weak signature algorithm {cert.signature_algorithm}")
    if (cert.not_after - cert.not_before).days > MAX_VALIDITY_DAYS and not cert.is_ca:
        problems.append(f"validity of {(cert.not_after - cert.not_before).days} days exceeds {MAX_VALIDITY_DAYS}")
    if host:
        try:
            ok = str(ipaddress.ip_address(host)) in cert.ip_addresses
        except ValueError:
            ok = any(hostname_matches(name, host) for name in cert.dns_names)
        if not ok:
            problems.append(f"{host} is not covered by the certificate's names")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect an X.509 certificate")
    parser.add_argument("cert")
    parser.add_argument("--host")
    args = parser.parse_args(argv)
    raw = open(args.cert, "rb").read()
    der = pem_to_der(raw.decode("ascii", errors="replace")) if b"-----BEGIN" in raw else raw
    cert = parse_certificate(der)
    print(f"Subject:   {cert.format_name(cert.subject)}")
    print(f"Issuer:    {cert.format_name(cert.issuer)}")
    print(f"Serial:    {cert.serial:x}")
    print(f"Valid:     {cert.not_before:%Y-%m-%d %H:%M:%S} -> {cert.not_after:%Y-%m-%d %H:%M:%S}")
    print(f"Key:       {cert.key_type} {cert.key_bits} bits")
    print(f"Signature: {cert.signature_algorithm}")
    print(f"SANs:      {', '.join(cert.dns_names + cert.ip_addresses) or '(none)'}")
    problems = check(cert, args.host)
    for p in problems:
        print(f"WARNING:   {p}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
