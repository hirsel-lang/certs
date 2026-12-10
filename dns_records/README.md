# dns_records

Build a service-mode RFC 9460 HTTPS record with
`dns_records.https_record(priority, target, alpn)`. The target is a DNS name or
`.` for the owner. Pass the record to either DNS provider or use
`dns_records.https_wire` to encode the RDATA.
