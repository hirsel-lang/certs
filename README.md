# Certificates for Hirsel

This repository contains seven packages for ACME certificate issuance and renewal,
building X.509 certificates and requests, and Public Suffix List lookups.
Certs and its DNS providers share a workspace lock for the DNS record types and SigV4 binding.

| Package | Purpose |
| --- | --- |
| [`hirsel.ai/acme`](acme/) | ACME order state machine and renewal information |
| [`hirsel.ai/pki`](pki/) | X.509 v3 certificates and PKCS #10 requests for P-256 and Ed25519: build, parse, verify |
| [`hirsel.ai/psl`](psl/) | Pure Public Suffix List registrable-domain lookup (`registered`, `registered_offset`, `domain_bucket`) |
| [`hirsel.ai/dns_records`](dns_records/) | RFC 9460 HTTPS service bindings |
| [`hirsel.ai/dns_cloudflare`](dns_cloudflare/) | DNS-01 challenge records through the Cloudflare DNS API |
| [`hirsel.ai/dns_route53`](dns_route53/) | DNS-01 challenge records through the Amazon Route 53 API |
| [`hirsel.ai/certs`](certs/) | Durable Place that obtains, renews and holds certificates |

Use Hirsel 0.6.0 or newer. From a consumer package, run
`hirsel add github:hirsel-lang/certs/certs@<commit> --plan` to inspect the
binding and its authority. Run the same command without `--plan` and with
`--allow` set to the capability kinds you grant. Replace `certs` in the member
path to use a protocol or provider package on its own.

`hirsel test acme --all --locked` exercises the ACME step functions.
`hirsel test certs --all --locked` exercises the certificate Place, including both
DNS providers against scripted HTTP exchanges. The
[certificate specification](https://github.com/hirsel-lang/hirsel/blob/main/docs/spec/certs.md)
describes the Place and its host contract.


For serving, pass a `certs.Config` to `certs_host.serve`. Start with
`certs.defaults()` or parse operator settings with `certs.read_config`. The production and staging directories use the Let's Encrypt budget and IP profile preset. Other directories use no budgets unless selected. The carrier accepts cleartext only at an explicitly selected HTTP origin. Supply a CA root bundle separately from the DNS provider's system trust.

Operator-provided PEM chains and PKCS#8 DER keys go through the same proof and edge KEK wrapping as issued pairs. Use `certs.supply_pkcs8` to prepare P-256, Ed25519 or 2,048–4,096-bit RSA rows for `Seed.supplied`. RSA serves over TLS only. Put per-name failures in `Seed.supply_errors`. Status reports `SupplyRefused(name, reason)` and the Store retains the last valid pair. Supplied names skip issuance and renewal until the operator removes the entry. The DNS providers accept custom HTTPS endpoints and the host can retain a Cred grant for renewable Route 53 credentials.

Use `certs.txt_grant` for challenge records. To publish an HTTPS service binding
for each catalogued name in a zone, supply an `address_provider` as a
`certs.https_grant`. The catalog reconciles the binding on addition and removal
through the granted carrier.

`mint_ticket`, `wrap_ticket`, `rotate_tickets`, `open_tickets`, and `open_edge_tickets`
form the fleet TLS 1.3 ticket key feed. Keys are minted from host randomness via
`secret.ticket_key`, wrapped under a host-granted `wrap`-only edge KEK, ordered newest
first (active primary plus retiring secondary), delivered in `read_edge` / `runner.EdgeSnapshot`,
and opened strictly as `tls_ticket` secrets into `tls.TicketKey` handles. The encrypting
key rotates every 12 hours and expired keys are pruned after 24 hours.

For QUIC, publish `identity_material` from the current certificate row through
`Latest`. Read it with `quic_identity`. Move the returned `ServingIdentity` fields
`chain`, `key` and `alg` into `quic.handshake.Identity` for `quic.set_identity`.
The algorithm follows the leaf key, P-256 or Ed25519.

## Regenerating the Public Suffix List

The pinned snapshot lives at `tests/public_suffix_list.dat` from [publicsuffix/list at 54a1e28](https://github.com/publicsuffix/list/tree/54a1e28ea37f29a8e4fdcc3d68efd9249b428b11).
Run `hirsel run . --frozen --package-store vendor --grant Dir=.` from the repository root.
The generator verifies the snapshot digest before writing `psl/psl_data.hirsel`.
