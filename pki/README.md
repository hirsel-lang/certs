# pki

X.509 v3 certificates ([RFC 5280](https://www.rfc-editor.org/rfc/rfc5280)) and PKCS #10
certification requests ([RFC 2986](https://www.rfc-editor.org/rfc/rfc2986)) for ECDSA
P-256 with SHA-256 and Ed25519 ([RFC 8410](https://www.rfc-editor.org/rfc/rfc8410)) keys.
It has deterministic DER and PEM builders and strict DER parsers.

Nothing in the package reads a clock or draws its own randomness. The caller supplies the
serial, the validity window and the keys. Only `self_signed`, `issue` and `signed_request`
sign, so a dependent grants `Random` and `Secret` to use them. A caller whose key lives
elsewhere uses the two-phase path instead, which needs no authority:
`tbs_certificate` or `tbs_request`, then its own signer, then `certificate` or `request`.

## Building

```hirsel
let root_subject = [Country("NL"), Organization("Example"), CommonName("Example Root")]
let root_params = pki.Params(
    serial: b"\x01",
    subject: clone(root_subject),
    not_before: not_before,
    not_after: not_after,
    extensions: [Constraints(Ca(Some(0))), Usage([KeyCertSign, CrlSign]), SubjectKeyId],
)
let mut root: Bytes = list.new()
pki.self_signed(mut root, root_params, root_key, root_public, r)?
let issuer = pki.Issuer(authority: pki.authority(root_subject, root_public)?, key: root_key)
let mut leaf: Bytes = list.new()
pki.issue(mut leaf, leaf_params, leaf_public, issuer, r)?
```

- **Names.** Use `Country`, `State`, `Locality`, `Organization`, `OrgUnit` and
  `CommonName`, one RDN each, in list order. `Country` is a two-letter PrintableString
  and the others are UTF8Strings.
- **Subject alternative names.** Use `DnsName` (an optional leading `*.`), `IpAddress`
  (IPv4 or IPv6, written as 4 or 16 octets), `Uri` and `Email`. The extension is
  critical exactly when the subject is empty, which only an issued certificate may have.
- **Extensions.**
  - `Constraints(EndEntity | Ca(path_len))`, critical.
  - `Usage`, critical. The named BIT STRING drops its trailing zero bits.
  - `ExtendedUsage` with `ServerAuth`, `ClientAuth`, `CodeSigning`, `EmailProtection`,
    `TimeStamping` and `OcspSigning`.
  - `SubjectKeyId` (the SHA-1 of the key bits) and `AuthorityKeyId`.

  Extensions are written in list order, each kind at most once.
- **Serials.** A serial is unsigned big-endian bytes. Leading zeros are dropped, and a
  set high bit gains a `00` sign octet. A zero serial, or one longer than 20 encoded
  octets, is refused.
- **Validity.** Times must be whole seconds. Dates in 1950–2049 are written as UTCTime
  and all others as GeneralizedTime.
- **Refusals.** The builder refuses what RFC 5280 forbids: keyCertSign without a CA, an
  empty subject without alternative names, a CA with an empty subject, a repeated or
  empty extension, and a reversed validity window. A refused build leaves `out`
  unchanged.

`signed_request` builds a CSR. Its extensions go into one `extensionRequest` attribute;
`AuthorityKeyId` is refused there. `certificate_pem` and `request_pem` write PEM.

## Parsing

```hirsel
let der = pki.certificate_der(pem)?
let cert = pki.parse_certificate(der)?
let names = pki.extension_list(cert.extensions)?
let key = pki.public_key(cert.public)?
```

`parse_certificate` and `parse_request` read strict DER with minimal lengths, no trailing
bytes, matching inner and outer algorithms, and either RFC 5280 time form. Certificates may
have minimal signed serials of up to 20 octets, including zero. Negative serials retain
their signed contents and set `serial_negative`. `certificate_der` and `request_der` take
the DER out of a PEM block.

A `ParsedCertificate` or `ParsedRequest` borrows from the DER, so the DER must outlive it.
Parsing checks every field and copies none. These functions build the values a caller
keeps:

- `attributes(name)`: the known attributes of the issuer or subject.
- `public_key(info)`: the key.
- `extension_list(extensions)`: the extensions, in order.

Parse errors:

- `Malformed`: input that is not DER, a repeated extension, or a name form or key
  identifier field that RFC 5280 does not define. Defined name forms and purposes without
  a constructor here, such as directory names, are left out of the list.
- `Unsupported`: uncheckable request algorithms, unique identifiers, or an unknown
  critical extension.
- `BadSignature` (requests only): the self-signature does not verify. `parse_request`
  checks it.

`verify_certificate(cert, by)` returns `Verified`, `WrongSignature` or `CannotVerify`. Only the first establishes a valid signature. Unknown public keys preserve the DER AlgorithmIdentifier and key bits as `RawKey`. Unrecognized signature identifiers round-trip as `RawSignature`.
`authority_of(cert)` turns a parsed CA certificate into the `Authority` that issues under
it. Chain building and path validation belong to `std.x509_key.verify_chain`.

## Checks

`hirsel test pki --all --locked` runs the laws. Every expected value comes from outside the
package:

- the OpenSSL and Python `cryptography` reference vectors of Hirsel's std `x509_build`
  laws;
- DER written out by hand from RFC 5280 and X.690;
- `std.x509_key.verify_chain`, which shares no code with this package;

- NIST PKITS and x509-limbo paths with their published verdicts, x509-limbo certificates as
  Python `cryptography` reads them, and Wycheproof's P-256 and Ed25519 signatures.
  [NOTICES.md](../NOTICES.md) names the revisions and the cases left out.

[`tests/pki_openssl`](../tests/pki_openssl/) is a cross-check in CI against the
`openssl` command line. It verifies a chain under `-x509_strict` by DNS name, IP address
and email; prints every extension; checks the 2049/2050 time forms; and verifies both CSR
self-signatures.
