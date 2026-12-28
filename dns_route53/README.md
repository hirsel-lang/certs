# dns_route53

Set the provider endpoint with `endpoint(BASE)` for the default or pass an HTTPS base URL. The base includes the API path. SigV4 covers the configured authority and path, including change polling.

Amazon Route 53 DNS-01 challenge operations as a step function over a call value.
The caller sends each request. The `certs` package uses this provider for
`present`, `clear` and `lookup`.
[Certs specification, CERT-4](https://github.com/hirsel-lang/hirsel/blob/main/docs/spec/certs.md#cert-4-challenges).

## The credential grant

```hirsel signatures dns_route53/dns_route53
pub type Provider: send { hosted_zone: String, credentials: std.cred.Credentials, ttl: u32, poll_ms: u64 }
pub fn share(p: Provider) -> Provider
```

`hosted_zone` is the hosted zone's id, such as `Z1D633PJN98FT9`. `credentials` is the
operator's AWS credential, granted to the Place as an entry and never written in source:

- an access key id;
- the secret access key, as a `Secret` sealed for `kdf` (`hirsel.ai/aws_sigv4` derives the signing
  key from it, and its bytes are never read);
- the session token, or `""`.

The grant needs `route53:ListResourceRecordSets`, `route53:ChangeResourceRecordSets`
and `route53:GetChange` on that zone. Requests are signed with SigV4 for `us-east-1`,
which is where the global Route 53 endpoint signs.

## The step contract

```hirsel signatures dns_route53/dns_route53
pub fn call(p: Provider, op: Op, name: String, value: String) -> Call
pub fn address_zone(text: String) -> Result[AddressZone, Error]
pub fn address(p: Provider, zone: AddressZone, op: Op, name: String, ip: Ip) -> Call
pub fn sync(p: Provider, id: String) -> Call
pub fn next(p: Provider, c: Call, clock: Clock) -> Next
pub fn step(take c: Call, status: u16, take body: Bytes) -> Call
```

`call` starts a `Present`, `Clear` or `Lookup` of the TXT value `value` at `name`. `next`
is the request to send now, `Send(fetch, wait_ms)`, or where the call ended: `Done(found)`
says whether the value is in the name's TXT set, and `Failed(error)` is a refusal (the
status and the error document's `Code`), a reply that is not the documented shape, or a
signing failure. `step` reads the reply to the request `next` returned.

- **The lookup** is `ListResourceRecordSets` with `name`, `type=TXT` and `maxitems=1`.
  Route 53 lists from that name onward, so the name's set is the first one returned
  exactly when it exists. The lookup reads its TXT values and its TTL.
- **Present** reads first. If the value is already in the set, it is done. Otherwise it
  sends an `UPSERT` of the set with the value added, then polls `GetChange` every
  `poll_ms` until the change is `INSYNC`.
- **Clear** reads first. If the value is absent, it is done. If it is the set's only
  value, it sends a `DELETE` of the set exactly as read. Otherwise it sends an `UPSERT` of
  the other values.

Because each call reads before it writes, a call sent twice changes nothing twice. That is
why `certs@1` can resolve a doubtful call by its lookup.

## Address records

`address` does the same three operations for an A or AAAA value selected by the
IP family. Both `address` and `https` require a validated `AddressZone`.
Its apex and descendants are in scope. An out-of-zone owner returns
`OutsideZone` before sending.
Route 53 atomically replaces a simple address set using its exact previous values
and TTL. It refuses aliased or routed sets. An address call does not wait for its
change to propagate: when Route 53 accepts a change, `next` returns `Accepted(id)` with
the change id (`C2682N5HXP0BZ4` from `/change/C2682N5HXP0BZ4`). The caller can store
that id and later start `sync(provider, id)`, which polls `GetChange` every `poll_ms`
until the change is `INSYNC` and then ends `Done(true)`. An id that is not a Route 53
change id ends `Failed(UnknownChange)` without a request.


## HTTPS records

Build a service-mode binding with `dns_records.https_record(priority, target, alpn)`. The
target is a DNS name or `.` for the owner. Pass the binding and the zone to
`https` to present, clear or look it up. `dns_records.https_wire` returns the RFC 9460
RDATA. The provider sends the corresponding values through its HTTP API.
