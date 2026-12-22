package bpf

import "fmt"

// EtherType identifies the protocol carried by an Ethernet frame.
// Historical protocol names are retained for older captures.
type EtherType uint16

const (
	ETHERTYPE_PUP EtherType = 0x0200
	// Berkeley Sprite.
	ETHERTYPE_SPRITE EtherType = 0x0500
	ETHERTYPE_NS     EtherType = 0x0600
	ETHERTYPE_IP     EtherType = 0x0800
	ETHERTYPE_ARP    EtherType = 0x0806
	ETHERTYPE_WOL    EtherType = 0x0842
	// First of 16 BSD trailer encapsulation types.
	ETHERTYPE_TRAIL EtherType = 0x1000
	// DEC maintenance operations, dump/load.
	ETHERTYPE_MOPDL EtherType = 0x6001
	// DEC maintenance operations, remote console.
	ETHERTYPE_MOPRC EtherType = 0x6002
	ETHERTYPE_DN    EtherType = 0x6003
	ETHERTYPE_LAT   EtherType = 0x6004
	// DEC Systems Communication Architecture.
	ETHERTYPE_SCA       EtherType = 0x6007
	ETHERTYPE_REVARP    EtherType = 0x8035
	ETHERTYPE_LANBRIDGE EtherType = 0x8038
	// Historical DEC naming service identifier.
	ETHERTYPE_DECDNS EtherType = 0x803c
	// Historical DEC time service identifier.
	ETHERTYPE_DECDTS EtherType = 0x803e
	// Stanford V experimental protocol.
	ETHERTYPE_VEXP EtherType = 0x805b
	// Stanford V production protocol.
	ETHERTYPE_VPROD      EtherType = 0x805c
	ETHERTYPE_ATALK      EtherType = 0x809b
	ETHERTYPE_AARP       EtherType = 0x80f3
	ETHERTYPE_8021Q      EtherType = 0x8100
	ETHERTYPE_IPX        EtherType = 0x8137
	ETHERTYPE_IPV6       EtherType = 0x86dd
	ETHERTYPE_MPLS       EtherType = 0x8847
	ETHERTYPE_MPLS_MULTI EtherType = 0x8848
	ETHERTYPE_PPPOED     EtherType = 0x8863
	ETHERTYPE_PPPOES     EtherType = 0x8864
	ETHERTYPE_EAPOL      EtherType = 0x888e
	ETHERTYPE_SVLAN      EtherType = 0x88a8
	ETHERTYPE_LLDP       EtherType = 0x88cc
	ETHERTYPE_MACSEC     EtherType = 0x88e5
	ETHERTYPE_PTP        EtherType = 0x88f7
	ETHERTYPE_LOOPBACK   EtherType = 0x9000
	// Legacy QinQ tag, distinct from the 0x88a8 service tag.
	ETHERTYPE_8021QINQ EtherType = 0x9100
)

var ethertypeNames = map[EtherType]string{
	ETHERTYPE_PUP:        "Xerox PUP",
	ETHERTYPE_SPRITE:     "Sprite",
	ETHERTYPE_NS:         "Xerox NS",
	ETHERTYPE_IP:         "IPv4",
	ETHERTYPE_ARP:        "ARP",
	ETHERTYPE_WOL:        "Wake-on-LAN",
	ETHERTYPE_TRAIL:      "Trailer encapsulation (base)",
	ETHERTYPE_MOPDL:      "DEC MOP dump/load",
	ETHERTYPE_MOPRC:      "DEC MOP remote console",
	ETHERTYPE_DN:         "DECnet",
	ETHERTYPE_LAT:        "DEC LAT",
	ETHERTYPE_SCA:        "DEC SCA",
	ETHERTYPE_REVARP:     "RARP",
	ETHERTYPE_LANBRIDGE:  "DEC LANBridge",
	ETHERTYPE_DECDNS:     "DEC DNS",
	ETHERTYPE_DECDTS:     "DEC DTS",
	ETHERTYPE_VEXP:       "Stanford V (experimental)",
	ETHERTYPE_VPROD:      "Stanford V (production)",
	ETHERTYPE_ATALK:      "AppleTalk",
	ETHERTYPE_AARP:       "AARP",
	ETHERTYPE_8021Q:      "802.1Q VLAN",
	ETHERTYPE_IPX:        "IPX",
	ETHERTYPE_IPV6:       "IPv6",
	ETHERTYPE_MPLS:       "MPLS unicast",
	ETHERTYPE_MPLS_MULTI: "MPLS multicast",
	ETHERTYPE_PPPOED:     "PPPoE discovery",
	ETHERTYPE_PPPOES:     "PPPoE session",
	ETHERTYPE_EAPOL:      "EAPOL",
	ETHERTYPE_SVLAN:      "802.1ad service VLAN",
	ETHERTYPE_LLDP:       "LLDP",
	ETHERTYPE_MACSEC:     "MACsec",
	ETHERTYPE_PTP:        "PTP",
	ETHERTYPE_LOOPBACK:   "Ethernet loopback",
	ETHERTYPE_8021QINQ:   "Legacy QinQ",
}

func (v EtherType) String() string {
	if name, ok := ethertypeNames[v]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", uint16(v))
}
