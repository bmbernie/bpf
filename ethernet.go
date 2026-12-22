package bpf

const (
	ETHERMTU       = 1500
	ETHER_ADDR_LEN = 6
	ETHER_HDRLEN   = 14
)

const (
	SizeofMacAddress = ETHER_ADDR_LEN
	SizeofEtherType  = 2
	ETHERTYPE_SVLAN  = 0x88a8
)

type EthernetHdr struct {
	DstMacAddr, SrcMacAddr [ETHER_ADDR_LEN]byte
	EtherType              uint16
}
