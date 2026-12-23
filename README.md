<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
  <img alt="linkweaver" src="docs/assets/wordmark-light.svg" width="460">
</picture>

Maps a switched network from packet captures. linkweaver reads the LLDP
and CDP adverts and the spanning tree BPDUs that switches, routers,
phones and access points send on every port, finds the devices, links
them port to port, works out the spanning tree and flags rogue root
bridges, bridges on host ports, links whose ends disagree, a root that
keeps moving and a topology that never settles.

[![ci](https://github.com/betulaydurmuss/linkweaver/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/linkweaver/actions/workflows/ci.yml)
[![codeql](https://github.com/betulaydurmuss/linkweaver/actions/workflows/codeql.yml/badge.svg)](https://github.com/betulaydurmuss/linkweaver/actions/workflows/codeql.yml)
![Go 1.25](https://img.shields.io/badge/go-1.25-111111)
[![MIT](https://img.shields.io/badge/license-MIT-4b5563)](LICENSE)

## What it does

Every managed switch tells its neighbours who it is, many times a minute:
its name, platform and software, the port the frame left from, its
native VLAN, duplex and largest frame, and, through spanning tree, which
bridge it believes is the root and how far away that root is. One
capture on one port shows a single neighbour; a few captures on a few
ports, or one pcapng file recorded on several interfaces, show how the
network is wired and whether it is stable.

linkweaver reads pcap and pcapng files, decodes Ethernet with VLAN and
QinQ tags, 802.3 LLC and SNAP, and Linux cooked frames, and reads:

- **LLDP**: chassis and port identifiers, port description, system name
  and description, capabilities, management addresses, the 802.1 port
  VLAN and VLAN names, and the 802.3 MAC/PHY and maximum frame size;
- **CDP** versions 1 and 2: device identifier, port, addresses,
  capabilities, software, platform, VTP domain, native VLAN and duplex;
- **BPDUs**: 802.1D configuration and topology change notifications,
  RSTP and MSTP, and Cisco PVST+ with its VLAN.

Each capture file, or each interface of a pcapng file, is one **segment**.
Every source heard on a segment is a speaker, and speakers that share a
chassis, a bridge address or a name are one **device**. From them it
builds:

- **devices** with their role (switch, router, access point, phone or
  host), what they say about themselves and every port they were heard
  on;
- **links**: two devices heard on one segment, port to port, with the
  native VLAN, duplex, speed and frame size of each end;
- **the spanning tree** of each VLAN: the root every bridge names, its
  cost, the ports it sends on, the topology changes it raised, every time
  the root moved, and the ports that are probably blocking;
- a **topology map** that hangs every device under the root along the
  forwarding paths, with blocked links dashed.

It checks them against a **policy** that names the bridges allowed to be
root, the devices that belong, the ports that face hosts, the spanning
tree version and how many topology changes a minute are normal, and
raises **findings**: 15 checks, from a printer telling its software
version to a desk switch with priority 0 taking over the tree.

linkweaver only reads files. It never sends a frame and never talks to a
switch. It has no dependencies beyond the Go standard library.

## Architecture

```mermaid
flowchart LR
    F[pcap / pcapng<br/>files, upload, growing file] --> R[pcap reader]
    D[demo campus<br/>12 taps] --> C
    R --> C[capture<br/>one segment per file or interface]
    C --> K[frame<br/>Ethernet, VLAN, LLC/SNAP, SLL]
    K --> L[lldp / cdp / stp]
    L --> W[weave<br/>devices, links, trees]
    P[policy] --> W
    W --> O[report<br/>table, json, markdown]
    W --> S[panel<br/>API + SSE]
```

How speakers become devices, how links and blocked ports are worked out,
how each check decides, the limits and the policy format are described
in [docs/architecture.md](docs/architecture.md).

## Screenshots

The map: the verdict, the counts and the network as the captures saw it.
The root bridge is black and sits at the top; every other device hangs
under the one it is reached from. Dashed links are blocked by the
spanning tree, with a cross at the end that blocks; a diamond is a
segment where three devices spoke. Below, who was root over the capture,
with topology changes and the frames heard.

![Map](docs/screenshots/overview.png)

One switch: what it says about itself, its place in the spanning tree,
and its front panel, one socket for each port heard, black where another
switch is beyond, grey for other devices, hatched where the port blocks
and edged in red where something is wrong.

![Device](docs/screenshots/device-acc-1.png)

| | |
|---|---|
| ![Spanning tree](docs/screenshots/tree.png) | ![Core switch](docs/screenshots/device-core-1.png) |
| ![Devices](docs/screenshots/devices.png) | ![Links](docs/screenshots/links.png) |
| ![Segments](docs/screenshots/segments.png) | ![Findings](docs/screenshots/findings.png) |
| ![Policy](docs/screenshots/policy.png) | ![Captures](docs/screenshots/captures.png) |

## Install

```sh
go install github.com/betulaydurmuss/linkweaver/cmd/linkweaver@latest
```

Or download a binary from the [releases](https://github.com/betulaydurmuss/linkweaver/releases).

## Capturing

Discovery and BPDUs go to link-local group addresses, so a switch never
forwards them: capture on the port itself, a mirror of it or a tap.
A minute or two is enough for LLDP and CDP; spanning tree problems need
as long as they take to happen.

```sh
tcpdump -i eth0 -s 0 -w acc1-gi0-5.pcap 'ether proto 0x88cc or llc'
```

Give each capture point its own file, named after it; the file name
becomes the segment's name. A pcapng file with several interfaces is
read as one segment for each interface.

## Usage

```sh
# Audit captures from several ports against the site's policy
linkweaver audit -policy site.policy core1-te1.pcap acc1-gi0-5.pcap

# Only the serious findings, as Markdown for a ticket
linkweaver audit -policy site.policy -level bad -format markdown *.pcap > audit.md

# Fail a CI step or a cron job when anything serious turns up
linkweaver audit -policy site.policy -fail-on bad *.pcap

# Devices, one device with its ports, the links and the segments
linkweaver devices *.pcap
linkweaver device -id acc-1 *.pcap
linkweaver links -format json *.pcap
linkweaver segments *.pcap

# The spanning tree: root, bridges, root moves
linkweaver tree *.pcap

# Draft a policy from captures of a healthy network, check it
linkweaver learn -o site.policy *.pcap
linkweaver policy -check site.policy

# Every finding linkweaver can raise
linkweaver checks

# The panel, on files, on a file tcpdump is still writing, or on the demo
linkweaver serve -policy site.policy *.pcap
linkweaver serve -follow -policy site.policy /tmp/acc1.pcap
linkweaver serve -demo                    # http://127.0.0.1:8770/

# Write the demo capture and its policy to look at in other tools
linkweaver demo -o demo.pcapng -policy-out demo.policy
```

Flags come before file names.

```
$ linkweaver audit -policy demo.policy -limit 6 demo.pcapng
demo.pcapng  ethernet  4275 frames over 9m58s, policy demo.policy: at risk: the wrong box can reshape or split the network
12 devices (8 switches) on 12 segments, 10 links (2 blocked); 455 LLDP, 180 CDP, 3600 BPDUs; 3 unreadable
root core-1 (4096.00:00:5e:00:53:01), moved 6 times, 72 topology changes
findings: 3 bad, 13 warn, 1 info

LEVEL  FINDING               SUBJECT                            SEEN  LAST      DETAIL
bad    rogue-root            device 00:00:5e:00:53:66           6     09:04:50  00:00:5e:00:53:66 (0.00:00:5e:00:53:66) was named root of the spanning tree by core-1, acc-1, core-2, 00:00:5e:00:53:66, acc-3, acc-2
bad    bpdu-on-edge          port acc-1 Gi0/5                   17    09:04:58  17 BPDUs from 00:00:5e:00:53:66 on acc-1 Gi0/5, an edge port
bad    native-vlan-mismatch  link core-2 Te1/0/2 - acc-2 Te0/2  1     09:09:58  core-2 Te1/0/2 carries VLAN 1 untagged and acc-2 Te0/2 VLAN 10
warn   unknown-device        device 00:00:5e:00:53:66           1     09:04:58  00:00:5e:00:53:66 (switch) seen on demo.pcapng/tap8, which the policy's device lines do not name
warn   unknown-device        device prn-3f                      1     09:09:44  prn-3f (host) seen on demo.pcapng/tap9, which the policy's device lines do not name
warn   root-change           tree spanning tree                 6     09:05:00  the root moved 6 times: to 00:00:5e:00:53:66 (0.00:00:5e:00:53:66) at 09:04:00, ...
```

```
$ linkweaver devices -policy demo.policy demo.pcapng
DEVICE             ROLE    PLATFORM     PORTS  NEIGHBORS                             BRIDGE                         PROTOCOLS      WORST
00:00:5e:00:53:66  switch  -            1      acc-1                                 0.00:00:5e:00:53:66            rstp           bad
acc-1              switch  EX-2960X-48  4      core-1, core-2, 00:00:5e:00:53:66 +1  32768.00:00:5e:00:53:11        lldp cdp rstp  bad
core-1             switch  EX-9300-48P  4      core-2, acc-1, acc-2 +1               4096.00:00:5e:00:53:01 (root)  lldp cdp rstp  warn
...
```

### Policy

```
# The campus: two core switches, three access switches, a router and a lab.
root core-1 core-2 lab-1

device core-* acc-* rtr-* ap-* phone-* lab-*

# Desk ports of the access switches.
edge acc-1 Gi0/*
edge acc-2 Gi0/*
edge acc-3 Fa0/*

stp-version rstp
max-changes 4
```

| Statement | Meaning | Default |
|---|---|---|
| `root BRIDGE...` | the bridges allowed to be root, by name or MAC address; any other root is `rogue-root` | any bridge |
| `device NAME...` | the devices that belong; a trailing `*` matches a prefix. Any other is `unknown-device` | any device (the check is off) |
| `edge DEVICE PORT...` | ports that face hosts, where no bridge should be heard; `Gi0/*` matches a prefix and long names such as `GigabitEthernet0/1` match short ones | none |
| `stp-version stp\|rstp\|mstp\|pvst` | the spanning tree protocol every bridge should run | any one version, but not a mix |
| `max-changes N` | the most topology changes a minute before `topology-churn` | 4 |

Names and MAC addresses compare without regard to case, and a MAC may be
written with colons, dashes or dots.

`linkweaver learn` writes a draft from a capture of a healthy network:
the root most bridges named, every device by name, the ports where only
a host was heard as edge ports, and the spanning tree version heard
most. Devices with a serious finding or no name are left out, and
anything worth a second look is listed in the draft and on standard
error.

### Findings

| Level | Code | Raised when |
|---|---|---|
| bad | `rogue-root` | a bridge the policy does not allow is named root |
| bad | `bpdu-on-edge` | BPDUs are heard on a port the policy says faces hosts |
| bad | `native-vlan-mismatch` | the two ends of a link carry different VLANs untagged |
| warn | `unknown-device` | a device the policy does not list advertises itself |
| warn | `root-change`, `split-root` | the root moved during the capture, or bridges name different roots at its end |
| warn | `topology-churn` | more topology changes in a minute than allowed |
| warn | `stp-mix` | bridges run different spanning tree versions, or not the one the policy names |
| warn | `shared-segment` | three or more devices advertise on one segment: a hub, an unmanaged switch or a mirror port |
| warn | `duplex-mismatch`, `mtu-mismatch` | the ends of a link disagree on duplex or on the largest frame |
| warn | `neighbor-lost` | a device stopped advertising before the time to live it gave ran out |
| warn | `default-priority` | the root has the default priority 32768, so it was chosen by the lowest MAC address |
| warn | `malformed` | an LLDP, CDP or BPDU frame that could not be read |
| info | `version-exposed` | a device told its software version on a port where it was the only device |

`linkweaver checks` lists them with what each means and what to do.

### Formats and links

Classic pcap (microsecond and nanosecond, both byte orders) and pcapng
with several interfaces, their names and timestamp resolutions, across
several sections. Ethernet with 802.1Q and QinQ tags, 802.3 with LLC and
SNAP, and Linux cooked v1 and v2.

### Container

```sh
docker build -t linkweaver .
docker run --rm -p 127.0.0.1:8770:8770 -e LINKWEAVER_TOKEN=change-me linkweaver
```

The image runs the demo. [deploy/docker-compose.yml](deploy/docker-compose.yml)
serves the captures in a folder instead, read-only, against the policy
beside them, with uploads off.

## Limits

linkweaver sees what the captures saw. A port that only listens sends no
BPDUs, so alternate and root ports are inferred from what the
neighbours send and shown as such. Two devices heard on one segment are
taken to be linked: a capture on a mirror port that copies several ports
looks like a shared segment. Devices that advertise nothing, such as
unmanaged switches and most hosts, are not seen at all. MSTP instances
beyond the common spanning tree are not read.

## Security note

linkweaver reads untrusted files: every TLV length is checked before
use, a record is at most 256 KiB, and segments, speakers, findings, root
changes and the seconds of activity kept are all bounded, so a flood of
forged adverts cannot exhaust memory. Names and descriptions come from
the network and are always shown as text. The panel listens on loopback
by default; any other address needs `-listen-any` and a token. Uploads
are size-limited and can be turned off with `-max-upload 0`. The demo
uses only documentation addresses (192.0.2.0/24) and MAC addresses
(00:00:5e:00:53:00/24). See [SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Betülay Durmuş. See [LICENSE](LICENSE).
