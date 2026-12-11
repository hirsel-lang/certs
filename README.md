# Certificates for Hirsel

This repository contains five packages for ACME certificate issuance and renewal.
Route 53 has its own lock so it can use SigV4 1.0.2 while Certs uses Route 53 1.2.0 with the S3 bundled in the toolchain.

| Package | Purpose |
| --- | --- |
| [`hirsel.ai/acme`](acme/) | ACME order state machine and renewal information |
| [`hirsel.ai/dns_records`](dns_records/) | RFC 9460 HTTPS service bindings |
| [`hirsel.ai/dns_cloudflare`](dns_cloudflare/) | DNS-01 challenge records through the Cloudflare DNS API |
| [`hirsel.ai/dns_route53`](dns_route53/) | DNS-01 challenge records through the Amazon Route 53 API |
| [`hirsel.ai/certs`](certs/) | Durable Place that obtains, renews and holds certificates |

Use Hirsel 0.4.4 or newer. From a consumer package, run
`hirsel add github:hirsel-lang/certs/certs@<commit> --plan` to inspect the
binding and its authority. Run the same command without `--plan` and with
`--allow` set to the capability kinds you grant. Replace `certs` in the member
path to use a protocol or provider package on its own.

`hirsel test acme --locked` exercises the ACME step functions.
`hirsel test certs --locked` exercises the certificate Place, including both
DNS providers against scripted HTTP exchanges. The
[certificate specification](https://github.com/hirsel-lang/hirsel/blob/main/docs/spec/certs.md)
describes the Place and its host contract.


For serving, pass a `certs.Config` to `certs_host.serve`. Start with
`certs.defaults()` or parse operator settings with `certs.read_config`. Host
arguments can override the ACME directory, contact and terms agreement.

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
`Latest`. Read it with `quic_identity` and pass the result to `quic.set_identity`.
It carries the leaf-first DER chain and its TLS-serving Secret.
