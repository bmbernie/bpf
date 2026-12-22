package bpf

import "fmt"

// DatalinkType identifies a live capture link format. DLT values can differ
// from the LINKTYPE values stored in capture files.
type DatalinkType uint32

const (
	DLT_NULL             DatalinkType = 0
	DLT_EN10MB           DatalinkType = 1
	DLT_EN3MB            DatalinkType = 2
	DLT_AX25             DatalinkType = 3
	DLT_PRONET           DatalinkType = 4
	DLT_CHAOS            DatalinkType = 5
	DLT_IEEE802          DatalinkType = 6
	DLT_ARCNET           DatalinkType = 7
	DLT_SLIP             DatalinkType = 8
	DLT_PPP              DatalinkType = 9
	DLT_FDDI             DatalinkType = 10
	DLT_RAW              DatalinkType = 12
	DLT_PPP_ETHER        DatalinkType = 51
	DLT_IEEE802_11       DatalinkType = 105
	DLT_LOOP             DatalinkType = 108
	DLT_LINUX_SLL        DatalinkType = 113
	DLT_PFLOG            DatalinkType = 117
	DLT_IEEE802_11_RADIO DatalinkType = 127
	DLT_LINUX_SLL2       DatalinkType = 276
)

var datalinkNames = map[DatalinkType]string{
	DLT_NULL:             "BSD loopback (host order)",
	DLT_EN10MB:           "Ethernet",
	DLT_EN3MB:            "Experimental Ethernet",
	DLT_AX25:             "AX.25",
	DLT_PRONET:           "ProNET Token Ring",
	DLT_CHAOS:            "Chaos",
	DLT_IEEE802:          "IEEE 802.5 Token Ring",
	DLT_ARCNET:           "BSD ARCNET",
	DLT_SLIP:             "SLIP",
	DLT_PPP:              "PPP",
	DLT_FDDI:             "FDDI",
	DLT_RAW:              "Raw IP",
	DLT_PPP_ETHER:        "PPPoE",
	DLT_IEEE802_11:       "IEEE 802.11",
	DLT_LOOP:             "BSD loopback (network order)",
	DLT_LINUX_SLL:        "Linux cooked capture",
	DLT_PFLOG:            "PF log",
	DLT_IEEE802_11_RADIO: "Radiotap",
	DLT_LINUX_SLL2:       "Linux cooked capture v2",
	DLT_PKTAP:            "Apple PKTAP",
}

func (v DatalinkType) String() string {
	if name, ok := datalinkNames[v]; ok {
		return name
	}
	return fmt.Sprintf("DatalinkType(%d)", uint32(v))
}
