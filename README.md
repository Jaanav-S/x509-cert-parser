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
