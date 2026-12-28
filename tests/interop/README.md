# Pebble interop

`run.py --work DIR --cache DIR` runs the `local/certs_interop` consumer
(`main.hirsel`) against [Pebble](https://github.com/letsencrypt/pebble) v2.10.3 and
`pebble-challtestsrv`. CI runs `--case pebble` as the `interop` job in
`.github/workflows/interop.yml`.

The consumer drives `acme.request` and `acme.step` through `certs.carrier`: real
HTTPS, real JWS, POST-as-GET reads, Pebble's nonces and its `Retry-After` fields.
Pebble keeps its default 5% rejection of good nonces, so the `badNonce` retry
runs. Pebble validates without its random sleep (`PEBBLE_VA_NOSLEEP=1`).

## Setup

- `run.py` downloads both Pebble release archives and checks them against the
  SHA-256 values in `BINARIES`.
- Pebble's ACME port is TLS under a throwaway P-256 CA from `run.py`. The
  consumer trusts only that CA: the build bakes in a `Tls` grant pinned to its
  SHA-256, and the carrier receives the CA as `Roots`.
- The account key is a P-256 key from `openssl genpkey`. The consumer gets it as
  a `sign(p256)` file Secret. The oracle client below signs with the same key.
- `pebble-challtestsrv` answers every A query with 127.0.0.1. It serves the
  HTTP-01 responses and the DNS-01 TXT records the consumer publishes through its
  management port. The consumer serves TLS-ALPN-01 itself: it builds the
  challenge certificate with `std.x509_build.acme_tls_alpn_p256` and offers only
  `acme-tls/1`.

## Cases

| Case | What it does |
| --- | --- |
| http | Issues a certificate through HTTP-01. |
| dns | Issues a certificate through DNS-01. |
| alpn | Issues a certificate through TLS-ALPN-01. |
| renew | Reads the http certificate's renewal information (ARI), then orders its replacement with `replaces`. Pebble may reuse the valid authorization, and then no proof is published. |

## Oracles

None of these share code with the packages.

- `openssl verify` checks each issued chain against Pebble's root, read from
  its management port, with the order's name as the verified host.
- `run.py` has its own JWS client (ES256 signed by `openssl dgst`). It reads
  the account's orders from Pebble. Each case needs a `valid` order for its
  name whose certificate is the consumer's leaf. The renewal order's `replaces`
  must equal the certificate ID that `run.py` computes from the old
  certificate's AKI and serial (RFC 9773 section 4.1).
- For TLS-ALPN-01, the consumer prints `alpn-ready` once its responder listens,
  while the challenge is still pending. `run.py` then runs
  `openssl s_client -alpn acme-tls/1` against the responder. The handshake must
  negotiate `acme-tls/1`. The certificate's only SAN must be the name, and it
  must carry a critical acmeIdentifier holding SHA-256 of `token.thumbprint`.
  `run.py` reads the token from Pebble and computes the RFC 7638 thumbprint
  itself. Pebble's own validation handshake must also complete.
- ARI: the window the consumer read must equal the window Pebble serves to a
  plain GET of `renewalInfo/<id>`.
- Every `Retry-After` wait the consumer took lies within what Pebble can send.
  Pebble's setting is 2 s. It sends either delay-seconds or an IMF-fixdate,
  which is read against the wall clock to the second. Finalize always carries
  one, so at least one wait must happen.

The harness requires Go for the independent plain HTTP issuer. It verifies the pinned Pebble source archive and changes the ACME listener and expected JWS scheme to HTTP. Management still uses verified TLS. Both issuers require external account binding with a synthetic MAC key. The OpenSSL fixtures exercise P-256 and Ed25519 pairs and verify that Front refuses P-384.

With a kit whose `std.https` supports RSA, run `--case rsa` in a workspace
locked to that kit. OpenSSL checks the hostname, trust chain and exact leaf
over TLS 1.3 before and after the same server rotates from RSA-2048 to
RSA-4096. Both installs also reject a mismatched key. The pinned CI seed
lacks the RSA installation proof. The default runs both cases.
