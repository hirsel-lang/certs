# dns_cloudflare

Set the provider endpoint with `endpoint(BASE)` for the default or pass an HTTPS base URL. The base includes the API path. The token must carry the matching host in its TLS send policy.

Cloudflare DNS-01 challenge operations as a step function over a call value.
The caller sends each request. The `certs` package uses this provider for
`present`, `clear` and `lookup`.
[Certs specification, CERT-4](https://github.com/hirsel-lang/hirsel/blob/main/docs/spec/certs.md#cert-4-challenges).

## The credential grant

```hirsel signatures dns_cloudflare/dns_cloudflare
pub type Provider: send { zone_id: String, token: Secret, ttl: u32 }
pub fn share(p: Provider) -> Provider
```

`zone_id` is the zone's identifier. `token` is an API token with the `Zone.DNS: Edit`
permission on that zone. It is the operator's grant to the Place as an entry, and is
never written in source. It is sent only as `Authorization: Bearer`, inside a protected
header, so its bytes never pass through this package.

## The step contract

```hirsel signatures dns_cloudflare/dns_cloudflare
pub fn call(p: Provider, op: Op, name: String, value: String) -> Call
pub fn address_zone(text: String) -> Result[AddressZone, Error]
pub fn address(p: Provider, zone: AddressZone, op: Op, name: String, ip: Ip) -> Call
pub fn next(p: Provider, c: Call) -> Next
pub fn step(take c: Call, status: u16, take body: Bytes) -> Call
```

`call` starts a `Present`, `Clear` or `Lookup` of the TXT value `value` at `name`. `next`
is the request to send now, `Send(fetch)`, or where the call ended: `Done(found)` says
whether a TXT record of the value is at the name, and `Failed(error)` is a refusal (the
status and the first error's code), a reply that is not the v4 envelope, or a name whose
TXT records do not fit in one page. `step` reads the reply to the request `next` returned.

- **The lookup** lists the zone's records with `type=TXT`, `name=<name>` and the largest
  page. It reads each record's id, type, name and content. Content matches with or without
  the quotes of a character-string.
- **Present** reads first. If a record of the value is there, it is done. Otherwise it
  creates one.
- **Clear** reads first. It deletes a record of the value by the id the read found, then
  reads again, until none is left.

Because each call reads before it writes, a call sent twice creates nothing twice and
deletes nothing that is not there. That is why `certs@1` can resolve a doubtful call by
its lookup.

## Address records

`address` does the same three operations for an A or AAAA value selected by the
IP family. Both `address` and `https` require a validated `AddressZone`.
Its apex and descendants are in scope. An out-of-zone owner returns
`OutsideZone` before sending.
Cloudflare creates or deletes a record by its address and keeps other addresses at
the name.


## HTTPS records

Build a service-mode binding with `dns_records.https_record(priority, target, alpn)`. The
target is a DNS name or `.` for the owner. Pass the binding and the zone to
`https` to present, clear or look it up. `dns_records.https_wire` returns the RFC 9460
RDATA. The provider sends the corresponding values through its HTTP API.
