# cert-inspector

An ASN.1 DER decoder and X.509 certificate parser written from the specs
(X.690 and RFC 5280), using only the Python standard library. It reads
PEM or DER certificates and checks them for common problems.

## Usage

```
python x509parse.py server.pem
python x509parse.py server.pem --host api.example.com
```

```
Subject:   CN=example.test, O=Example Test Org, C=IN
Issuer:    CN=example.test, O=Example Test Org, C=IN
Serial:    637c0b82...
Valid:     2026-01-01 00:00:00 -> 2028-01-01 00:00:00
Key:       RSA 2048 bits
Signature: sha256WithRSAEncryption
SANs:      example.test, *.example.test, 192.0.2.1
```

## Checks

- Expired or not yet valid
- Self-signed
- RSA keys under 2048 bits
- SHA-1 or MD5 signatures
- Hostname not covered by the SANs (wildcards follow RFC 6125: `*`
  matches exactly one label, and never a public suffix like `*.com`)
- Validity longer than 398 days (the CA/Browser Forum limit)

## How DER decoding works

Every DER value is a tag-length-value triple. The tag byte encodes the
class (universal, application, context-specific, private), whether the
value is constructed (contains more TLVs) and the type number. Lengths
under 128 fit in one byte; longer ones say how many length bytes follow.
`decode()` turns that into nested Python objects.

## Tests

The tests use a real certificate generated with OpenSSL.

```
python -m pytest
```
