# How linkweaver works

linkweaver turns frames into a picture of a switched network in four
steps: it reads the capture, decodes each frame down to its discovery or
spanning tree message, gathers the messages by the segment they were
heard on and the device that sent them, and derives devices, links and
trees from what was gathered. Checks then run over the result.

```
internal/pcap      pcap and pcapng reader, pcapng writer, following a growing file
internal/frame     Ethernet, 802.1Q/QinQ, 802.3 LLC/SNAP, Linux cooked v1/v2
internal/lldp      LLDPDU: mandatory and optional TLVs, 802.1 and 802.3 extensions
internal/cdp       CDP v1/v2 TLVs and checksum
internal/stp       802.1D, RSTP, MSTP and PVST+ BPDUs, bridge identifiers
internal/policy    the policy format
internal/weave     segments, speakers, devices, links, trees, checks, views
internal/capture   one capture: reading files into a weave, live updates
internal/report    table, JSON and Markdown output
internal/server    the panel's API, stream and embedded pages
internal/demo      a campus seen through twelve taps, with a spanning tree simulator
```

## Segments and speakers

A segment is one capture point. A frame read from file `acc1.pcap` belongs
to segment `acc1.pcap`; a frame read from interface `tap3` of a pcapng file
`campus.pcapng` belongs to `campus.pcapng/tap3`. Frames the demo plays
live belong to the interface they came on.

Within a segment every source MAC that sent a readable LLDP, CDP or BPDU
frame is a speaker. A speaker keeps the latest LLDP advert and the latest
CDP advert it sent, and for each VLAN its spanning tree state: the last
BPDU, how many it sent, the versions they used, the topology changes it
raised and every time the root it named changed.

A frame that cannot be read creates no speaker. It is counted against its
segment, sender and protocol and turns into a `malformed` finding.

A topology change is counted once when it starts: a topology change
notification, or the change flag of a configuration or RSTP BPDU going up
after a BPDU without it.

## From speakers to devices

The same box is usually heard on several segments, from several MAC
addresses, in several protocols. Speakers are joined into devices with a
union-find over what identifies them:

- the LLDP chassis identifier;
- the bridge address in the BPDUs it sends;
- its name, from the LLDP system name or the CDP device identifier, also
  without its domain (`core-1.example.net` and `core-1` are one name);
- the source MAC itself.

Two speakers that share a name but give different chassis identifiers are
kept apart.

A device's role comes from the capabilities it announces and from whether
it sends BPDUs, in this order: phone, access point, switch (a bridge or a
BPDU sender), router, host, or plain device. Its identifier is its name
without domain, or its bridge address, or its first MAC.

Ports are grouped by name, short and long forms taken as one
(`GigabitEthernet1/0/3` and `Gi1/0/3`). A port's name comes from the LLDP
port identifier or description, the CDP port, or for a box that only sends
BPDUs its spanning tree port number.

## Links and segments

A segment where exactly two devices spoke is a link between the ports
they spoke from. The ends are compared:

- native VLAN, from the LLDP port VLAN or the CDP native VLAN: different
  is `native-vlan-mismatch`;
- duplex, from CDP or the LLDP MAU type: different is `duplex-mismatch`;
- largest frame, from the 802.3 maximum frame size: different is
  `mtu-mismatch`;
- speed, from the MAU type: shown on the link, no finding.

A segment with one device is a stub, most often a host port. A segment
with three or more is shared: a hub, an unmanaged switch, or a mirror
port copying several ports.

## Spanning trees

There is one tree for each VLAN that PVST+ BPDUs name, and one for plain
802.1D, RSTP and MSTP BPDUs. A bridge is every device that sent BPDUs for
the tree. For each bridge the tree keeps the root it named last, its cost
to the root, the ports it sent on, its versions, its BPDUs and topology
changes, and its claims: every time the root it named changed.

The root of the tree is the root most bridges name at the end of the
capture, counting only bridges heard in the last 30 seconds, so a box
that has gone quiet does not vote. Claims of all bridges are put in
order; a change of the named root more than 30 seconds after the last one
is a move.

### Port roles

RSTP BPDUs carry the role of the port that sent them. 802.1D ones do not,
and a blocked port sends nothing at all, so roles are also inferred: when
a bridge hears BPDUs naming the root on several of its links but sends
none there itself, the link whose sender is closest to the root (lowest
cost, then lowest bridge identifier, then lowest port) leads to its root
port and the others to alternate ports. A link with an alternate end is
drawn as blocked, with a cross at that end. Only BPDUs heard in the last
30 seconds count, so a port that blocked while a rogue root was up and
then moved on is not shown blocked.

## Checks

Checks run once for each version of the data, and their findings are
kept in catalogue order, serious first.

| Code | How it decides |
|---|---|
| `rogue-root` | a bridge named root by any bridge, during the capture, that no `root` line matches; held against that bridge |
| `bpdu-on-edge` | BPDUs from another bridge heard on a port an `edge` line names |
| `native-vlan-mismatch` | the two ends of a link give different native VLANs |
| `unknown-device` | with `device` lines, a device no line matches by any of its names or MACs |
| `root-change` | the root of a tree moved at least once |
| `topology-churn` | more topology changes in any 60-second window than `max-changes`; names the bridges that raised most |
| `split-root` | bridges heard at the end name more than one root |
| `stp-mix` | bridges run more than one version, or one other than `stp-version` |
| `shared-segment` | three or more devices advertised on one segment |
| `duplex-mismatch`, `mtu-mismatch` | the ends of a link disagree |
| `neighbor-lost` | a device's last advert is older than its time to live at the end of the capture |
| `default-priority` | a root named at the end has priority 32768 |
| `malformed` | unreadable frames from one sender on one segment |
| `version-exposed` | a software version advertised on a stub segment, where only hosts listen |

`linkweaver learn` runs the checks, with the policy in force if any, and blames each
serious finding on the device it is about; those devices are left out of
the draft.

## Limits

| What | Bound |
|---|---|
| a capture record | 256 KiB |
| segments | 4 096 |
| speakers | 16 384 |
| findings | 2 048 |
| seconds of activity | 4 hours |
| root changes kept per speaker | 64 |
| senders of unreadable frames | 1 024 |
| activity steps sent to the panel | 120 |

What goes past a bound is counted in the summary as dropped.

## The panel

`linkweaver serve` serves a single page and a JSON API:

| Route | Answer |
|---|---|
| `GET /api/meta` | version, mode, whether uploads and a policy are on, the captures |
| `GET /api/captures` | the captures |
| `POST /api/captures?name=` | read an uploaded capture |
| `GET /api/captures/{id}` | summary, devices, links, segments, trees, findings and activity |
| `GET /api/captures/{id}/device?id=` | one device with its ports and trees |
| `GET /api/captures/{id}/learn` | a draft policy |
| `GET /api/captures/{id}/report?format=` | the audit as Markdown, JSON or text |
| `GET /api/policy`, `POST /api/policy/check` | the policy in force; check a policy text |
| `GET /api/checks` | the catalogue |
| `GET /api/stream` | server-sent events when captures change |

The page redraws when the stream says a capture grew, at most every two
seconds and never under someone typing. Every answer is `no-store`, the
Content Security Policy allows no inline script or style, and outside
loopback every route but the page itself needs the token.

## The demo

The demo is a small campus seen through twelve taps: two core switches,
three access switches, a router, an access point, and a phone and a printer
sharing one wire with `acc-3`, and a lab of two switches with their own root. A
spanning tree simulator decides every port's role from the bridges that
are up. Four minutes in, someone plugs a switch with priority 0 into a
desk port of `acc-1`, three times, and the root moves back and forth.
The access point goes quiet after six minutes, one link carries
different native VLANs at its ends, another different duplex and frame
sizes, and one tap catches three broken LLDP frames. Every check fires.
