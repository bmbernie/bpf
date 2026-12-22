package bpf

const (
	ETHERMTU       = 1500
	ETHER_ADDR_LEN = 6
	ETHER_HDRLEN   = 14
)

const (
	SizeofMacAddress = ETHER_ADDR_LEN
	SizeofEtherType  = 2
)

type EthernetHdr struct {
	DstMacAddr, SrcMacAddr [ETHER_ADDR_LEN]byte
	EtherType              EtherType
}
