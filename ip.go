package bpf

import "fmt"

// IPProtocol is an IPv4 protocol or IPv6 next-header number.
type IPProtocol uint8

const (
	IPPROTO_IP       IPProtocol = 0
	IPPROTO_ICMP     IPProtocol = 1
	IPPROTO_IGMP     IPProtocol = 2
	IPPROTO_IPIP     IPProtocol = 4
	IPPROTO_TCP      IPProtocol = 6
	IPPROTO_EGP      IPProtocol = 8
	IPPROTO_PUP      IPProtocol = 12
	IPPROTO_UDP      IPProtocol = 17
	IPPROTO_IDP      IPProtocol = 22
	IPPROTO_DCCP     IPProtocol = 33
	IPPROTO_IPV6     IPProtocol = 41
	IPPROTO_ROUTING  IPProtocol = 43
	IPPROTO_FRAGMENT IPProtocol = 44
	IPPROTO_RSVP     IPProtocol = 46
	IPPROTO_GRE      IPProtocol = 47
	IPPROTO_ESP      IPProtocol = 50
	IPPROTO_AH       IPProtocol = 51
	IPPROTO_ICMPV6   IPProtocol = 58
	IPPROTO_NONE     IPProtocol = 59
	IPPROTO_DSTOPTS  IPProtocol = 60
	// Linux BEET pseudo-header alias for wire protocol 94 (IP-within-IP).
	IPPROTO_BEETPH  IPProtocol = 94
	IPPROTO_PIM     IPProtocol = 103
	IPPROTO_COMP    IPProtocol = 108
	IPPROTO_SCTP    IPProtocol = 132
	IPPROTO_UDPLITE IPProtocol = 136
	IPPROTO_RAW     IPProtocol = 255
	// Protocol zero denotes IPv6 Hop-by-Hop Options on the wire.
	IPPROTO_HOPOPTS = IPPROTO_IP
)

var ipNames = map[IPProtocol]string{
	IPPROTO_IP:       "Hop-by-Hop Options",
	IPPROTO_ICMP:     "ICMP",
	IPPROTO_IGMP:     "IGMP",
	IPPROTO_IPIP:     "IPv4 encapsulation",
	IPPROTO_TCP:      "TCP",
	IPPROTO_EGP:      "EGP",
	IPPROTO_PUP:      "PUP",
	IPPROTO_UDP:      "UDP",
	IPPROTO_IDP:      "IDP",
	IPPROTO_DCCP:     "DCCP",
	IPPROTO_IPV6:     "IPv6 encapsulation",
	IPPROTO_ROUTING:  "IPv6 Routing",
	IPPROTO_FRAGMENT: "IPv6 Fragment",
	IPPROTO_RSVP:     "RSVP",
	IPPROTO_GRE:      "GRE",
	IPPROTO_ESP:      "ESP",
	IPPROTO_AH:       "AH",
	IPPROTO_ICMPV6:   "ICMPv6",
	IPPROTO_NONE:     "No Next Header",
	IPPROTO_DSTOPTS:  "IPv6 Destination Options",
	IPPROTO_BEETPH:   "IP-within-IP",
	IPPROTO_PIM:      "PIM",
	IPPROTO_COMP:     "IPComp",
	IPPROTO_SCTP:     "SCTP",
	IPPROTO_UDPLITE:  "UDP-Lite",
	IPPROTO_RAW:      "Reserved (raw socket)",
}

func (v IPProtocol) String() string {
	if name, ok := ipNames[v]; ok {
		return name
	}
	return fmt.Sprintf("IPProtocol(%d)", uint8(v))
}

// IPv4Header describes the fixed 20 bytes, with integers in host order.
type IPv4Header struct {
	VersionIHL, TOS                           uint8
	TotalLength, Identification, FlagsFragOff uint16
	TTL                                       uint8
	Protocol                                  IPProtocol
	Checksum                                  uint16
	SrcAddr, DstAddr                          [4]byte
}

type IPv6Header struct {
	VersionClassFlow uint32
	PayloadLength    uint16
	NextHeader       IPProtocol
	HopLimit         uint8
	SrcAddr, DstAddr [16]byte
}
