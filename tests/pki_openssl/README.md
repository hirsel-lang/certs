# OpenSSL cross-check for pki

`run.py [--hirsel PATH] [--openssl PATH]` runs the `local/pki_openssl` program
(`main.hirsel`). The program prints labelled PEM blocks built from fixed seeds:

- an Ed25519 root;
- a P-256 intermediate with pathLenConstraint 0;
- a P-256 leaf with every GeneralName form and serial 128;
- a self-signed certificate valid from 2049-12-31T23:59:59Z to 2050-01-01T00:00:00Z;
- P-256 and Ed25519 certification requests.

`run.py` then checks them with the `openssl` command line:

- `openssl verify -x509_strict` accepts the chain for the leaf's DNS name, its IPv4
  address and its email address, and refuses another name.
- `openssl x509 -text` shows the serial, the subject, every extension and the critical
  flags.
- `openssl asn1parse` shows UTCTime for 2049 and GeneralizedTime for 2050.
- `openssl req -verify` accepts both request self-signatures.

This is a local developer check. The hermetic laws in `pki/laws.hirsel` run in CI.
