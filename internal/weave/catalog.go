package weave

// Levels of a finding, worst first.
const (
	Bad  = "bad"
	Warn = "warn"
	Info = "info"
)

// Rank orders levels: higher is worse.
func Rank(level string) int {
	switch level {
	case Bad:
		return 3
	case Warn:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Kinds of subject a finding is about.
const (
	// KindDevice is a device that advertised itself or sent BPDUs.
	KindDevice = "device"
	// KindPort is one port of a device.
	KindPort = "port"
	// KindLink is a link between two devices.
	KindLink = "link"
	// KindSegment is a capture point: a file or one of its interfaces.
	KindSegment = "segment"
	// KindTree is a spanning tree: the plain tree, or one VLAN's.
	KindTree = "tree"
)

// Check describes one kind of finding.
type Check struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Title string `json:"title"`
	// Why says what it means.
	Why string `json:"why"`
	// Fix says what to do.
	Fix string `json:"fix"`
	// Policy is set when the check needs a policy to say anything.
	Policy bool `json:"policy,omitempty"`
}

// Checks lists every check, in the order findings are reported.
var Checks = []Check{
	{"rogue-root", Bad, "Root bridge the policy does not allow",
		"A bridge the policy does not name became the root of the spanning tree. Every switch then forwards along paths toward it: traffic may cross a slow link or pass through a box that can read it, and a switch that claims priority 0 can take the root from anywhere.",
		"Find the bridge and the port it sits behind. Enable root guard on ports that should never lead to the root and BPDU guard on ports facing hosts.", true},
	{"bpdu-on-edge", Bad, "Bridge heard on a port that faces hosts",
		"BPDUs arrived on a port the policy marks as an edge port. Someone plugged a switch into a desk port, or a host is speaking spanning tree; either can reshape the tree or loop the network.",
		"Find what is plugged into the port. Enable BPDU guard there so the port shuts itself when it happens again.", true},
	{"native-vlan-mismatch", Bad, "Ends of a link disagree on the native VLAN",
		"The two ends of a trunk carry untagged frames in different VLANs, so frames cross from one VLAN into another. It breaks traffic, and double-tagged frames can use it to hop VLANs.",
		"Set the same native VLAN on both ends, preferably one used for nothing else.", false},
	{"unknown-device", Warn, "Device the policy does not list",
		"A device advertised itself, or sent BPDUs, and the policy does not list it among the devices that belong.",
		"Find out what it is. Add it to the policy if it belongs.", true},
	{"root-change", Warn, "Root bridge changed",
		"Bridges announced a different root during the capture. While the tree settles, ports stop forwarding and addresses are flushed, and a moving root is the first sign of a rogue bridge or a failing link.",
		"Look at the spanning tree page for when and to which bridge. Pin the root with priorities on the core switches.", false},
	{"topology-churn", Warn, "Topology changes too often",
		"More topology changes in a minute than the policy allows. Each one flushes learned addresses so traffic floods; a flapping port or a host port without portfast makes them all day.",
		"Find the bridge that starts them and the port behind it. Mark host ports as edge ports so they do not cause changes.", false},
	{"split-root", Warn, "Bridges disagree on the root",
		"At the end of the capture not every bridge named the same root. Either these are separate switched networks, or a link between them is down or blocked in one direction.",
		"Check whether the networks should be joined, and if so the links between them.", false},
	{"stp-mix", Warn, "Spanning tree versions mixed",
		"802.1D bridges share a tree with RSTP or MSTP bridges, or a bridge runs another version than the policy's. RSTP falls back to the slow timers of 802.1D at the boundary, so failover takes tens of seconds there.",
		"Move every bridge in the tree to one version.", false},
	{"shared-segment", Warn, "More than two devices on one segment",
		"Three or more devices advertised themselves at one capture point. A hub, an unmanaged switch or a phone with a PC behind it sits in between, and links through it are not what the switches think.",
		"Find what joins them. Replace hubs, and check that unmanaged switches are expected there.", false},
	{"duplex-mismatch", Warn, "Ends of a link disagree on duplex",
		"One end runs full duplex and the other half. The link works but drops frames under load with late collisions and errors that look like a bad cable.",
		"Set both ends to auto-negotiate, or both to the same fixed speed and duplex.", false},
	{"mtu-mismatch", Warn, "Ends of a link disagree on the largest frame",
		"The two ends advertise different maximum frame sizes. Large frames from one side are dropped silently by the other, which breaks storage, tunnels and jumbo-frame traffic in ways that are hard to see.",
		"Set the same maximum frame size on both ends.", false},
	{"neighbor-lost", Warn, "Neighbor stopped advertising",
		"A device advertised itself and then went quiet for longer than its own time to live, or said it was shutting down. The link, the device or its discovery protocol went away during the capture.",
		"Check the device and the port it was seen on.", false},
	{"default-priority", Warn, "Root chosen by MAC address, not by design",
		"The root bridge runs the default priority of 32768, so it won the election only by having the lowest MAC address. Adding any switch with a lower address, or a higher priority elsewhere being lost, moves the root.",
		"Give the intended root a low priority (4096 or 0) and its backup the next one.", false},
	{"malformed", Warn, "Unreadable discovery or BPDU",
		"An LLDP, CDP or spanning tree message could not be read: a length that runs past the end, a missing mandatory field or an unknown type.",
		"Look at the frame in a packet viewer. Broken implementations and fuzzers both send these.", false},
	{"version-exposed", Info, "Software version told to a host port",
		"A device advertised its software version at a capture point where it was the only device: a host port. Anyone plugged in there learns the platform and version to look up its flaws.",
		"Turn off LLDP and CDP on ports facing hosts, or send them only where they are needed (phones, access points).", false},
}

// CheckFor returns the check with a code.
func CheckFor(code string) Check {
	for _, c := range Checks {
		if c.Code == code {
			return c
		}
	}
	return Check{Code: code, Level: Warn, Title: code}
}
