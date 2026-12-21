# Third-party notices

The Hirsel source in this repository is covered by the [MIT license](LICENSE).
No third-party source code or native archives are vendored.

The laws use examples from RFC 7515 and RFC 8555 and documented request and response shapes
from the Amazon Route 53 and Cloudflare DNS APIs.

The pki package follows RFC 5280, RFC 2986, RFC 2985, RFC 8410 and ITU-T X.690. While
designing it we read the certificate builders of
[rcgen](https://github.com/rustls/rcgen) (MIT OR Apache-2.0, commit 710d822) and Go's
[`crypto/x509`](https://github.com/golang/go/tree/master/src/crypto/x509) (BSD-3-Clause,
commit 203c30e) for their extension encodings and defaults. No code was copied from
either. The pki laws reuse the OpenSSL and Python `cryptography` reference vectors from
the std `x509_build` laws of [Hirsel](https://github.com/hirsel-lang/hirsel) (MIT).

The Public Suffix List data is distributed under the license in [certs/LICENSE-PSL](certs/LICENSE-PSL).

RFC 8555 §7.4 covers order finalization. The law `rfc8555_finalize_recovery_traces` replays 18 terminal traces against a scripted CA.
The model in `acme/proofs/Finalize.tla` emits the expected traces with TLC 1.7.4
(tla2tools.jar SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`).
From `acme/proofs` run `java -cp /path/to/tla2tools.jar tlc2.TLC -workers 2 Finalize`.
