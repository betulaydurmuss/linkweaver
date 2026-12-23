# Contributing

Thank you for wanting to help.

- Keep to the standard library; linkweaver has no dependencies and should
  stay that way.
- Run `gofmt`, `make lint` and `make test` before sending a change.
- A new check needs an entry in `internal/weave/catalog.go`, a test that
  raises it and one that does not, and a part in the demo campus so that
  `TestCampusFindsEveryCheck` still holds.
- A new TLV or BPDU field needs a `Marshal` that writes it and a `Parse`
  that reads it back, in `internal/lldp`, `internal/cdp` or `internal/stp`.
- Addresses in code, tests and documents come from the documentation
  ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 and
  the MAC block 00:00:5e:00:53:00/24.
- When reporting a parsing problem, a short capture helps most. If it
  cannot be shared, the output of
  `linkweaver device -id NAME -format markdown capture.pcap` for the device
  in question often does.

Commits follow [Conventional Commits](https://www.conventionalcommits.org/).
