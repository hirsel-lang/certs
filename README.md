# Certificates for Hirsel

This workspace contains four packages for ACME certificate issuance and renewal.

| Package | Purpose |
| --- | --- |
| [`hirsel.ai/acme`](acme/) | ACME order state machine and renewal information |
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
