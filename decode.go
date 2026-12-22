// Package bpf decodes Ethernet frames and provides BSD packet capture on
// macOS and FreeBSD. All decoded slices borrow the input until it is reused.
package bpf

import (
	"encoding/binary"
	"errors"
	"io"
)

var ErrMalformed = errors.New("malformed packet or BPF record")
var be = binary.BigEndian

type ARPHeader struct {
	HardwareType                                                   uint16
	ProtocolType                                                   EtherType
	HardwareLength, ProtocolLength                                 uint8
	Operation                                                      uint16
	SenderHardware, SenderProtocol, TargetHardware, TargetProtocol []byte
}

type TCPHeader struct {
	SrcPort, DstPort         uint16
	Sequence, Acknowledgment uint32
	DataOffset               uint8 // header length in bytes
	Flags                    uint8
	Window, Checksum, Urgent uint16
	Options                  []byte
}

type UDPHeader struct{ SrcPort, DstPort, Length, Checksum uint16 }
type ICMPHeader struct {
	Type, Code uint8
	Checksum   uint16
}

// Packet contains the layers present in a frame. EtherType is the inner
// protocol after VLAN tags. Check EtherType for IPv4 or IPv6 before using
// Protocol, since zero is a valid protocol number. After a successful decode,
// use Protocol to select TCP, UDP or ICMP only when Fragmented is false.
// Fragmented packets retain their fragment bytes without transport decoding.
type Packet struct {
	Ethernet       EthernetHdr
	VLANs          []byte // consecutive four-byte TPID/TCI pairs
	EtherType      EtherType
	ARP            ARPHeader
	IPv4           IPv4Header
	IPv4Options    []byte
	IPv6           IPv6Header
	IPv6Extensions []byte
	Fragmented     bool
	Protocol       IPProtocol
	TCP            TCPHeader
	UDP            UDPHeader
	ICMP           ICMPHeader
	Payload        []byte
}

// DecodeEthernet decodes a DLT_EN10MB frame. Unknown protocols leave the
// remaining bytes in Payload. On error the returned packet may be partial.
// Strict IPv4 length checks reject a zero total length, which can appear
// in outbound captures before TCP segmentation offload.
func DecodeEthernet(frame []byte) (Packet, error) {
	var p Packet
	if len(frame) < ETHER_HDRLEN {
		return p, io.ErrUnexpectedEOF
	}
	frame = frame[:len(frame):len(frame)]
	p.Ethernet = EthernetHdr{[6]byte(frame), [6]byte(frame[6:]), EtherType(be.Uint16(frame[12:]))}
	p.EtherType = p.Ethernet.EtherType
	off := 12
	for p.EtherType == ETHERTYPE_8021Q || p.EtherType == ETHERTYPE_SVLAN || p.EtherType == ETHERTYPE_8021QINQ {
		if len(frame)-off < 6 {
			return p, io.ErrUnexpectedEOF
		}
		off += 4
		p.EtherType = EtherType(be.Uint16(frame[off:]))
	}
	p.VLANs = frame[12:off:off]
	p.Payload = frame[off+2:]
	var err error
	switch p.EtherType {
	case ETHERTYPE_ARP, ETHERTYPE_REVARP:
		err = p.arp()
	case ETHERTYPE_IP:
		err = p.ipv4()
	case ETHERTYPE_IPV6:
		err = p.ipv6()
	}
	return p, err
}

func (p *Packet) arp() error {
	b := p.Payload
	if len(b) < 8 {
		return io.ErrUnexpectedEOF
	}
	h, n := int(b[4]), int(b[5])
	if h == 0 || n == 0 {
		return ErrMalformed
	}
	end := 8 + 2*(h+n)
	if len(b) < end {
		return io.ErrUnexpectedEOF
	}
	p.ARP = ARPHeader{
		HardwareType:   be.Uint16(b),
		ProtocolType:   EtherType(be.Uint16(b[2:])),
		HardwareLength: b[4],
		ProtocolLength: b[5],
		Operation:      be.Uint16(b[6:]),
		SenderHardware: b[8 : 8+h : 8+h],
		SenderProtocol: b[8+h : 8+h+n : 8+h+n],
		TargetHardware: b[8+h+n : end-n : end-n],
		TargetProtocol: b[end-n : end : end],
	}
	p.Payload = nil
	return nil
}

func (p *Packet) ipv4() error {
	b := p.Payload
	if len(b) < 20 {
		return io.ErrUnexpectedEOF
	}
	start, end := int(b[0]&15)*4, int(be.Uint16(b[2:]))
	if b[0]>>4 != 4 || start < 20 || end < start {
		return ErrMalformed
	}
	if end > len(b) {
		return io.ErrUnexpectedEOF
	}
	p.IPv4 = IPv4Header{
		VersionIHL:     b[0],
		TOS:            b[1],
		TotalLength:    uint16(end),
		Identification: be.Uint16(b[4:]),
		FlagsFragOff:   be.Uint16(b[6:]),
		TTL:            b[8],
		Protocol:       IPProtocol(b[9]),
		Checksum:       be.Uint16(b[10:]),
		SrcAddr:        [4]byte(b[12:]),
		DstAddr:        [4]byte(b[16:]),
	}
	p.IPv4Options = b[20:start:start]
	p.Payload = b[start:end:end]
	p.Protocol = p.IPv4.Protocol
	p.Fragmented = p.IPv4.FlagsFragOff&0x3fff != 0
	return p.transport()
}

func (p *Packet) ipv6() error {
	b := p.Payload
	if len(b) < 40 {
		return io.ErrUnexpectedEOF
	}
	if b[0]>>4 != 6 {
		return ErrMalformed
	}
	end := 40 + int(be.Uint16(b[4:]))
	if end > len(b) {
		return io.ErrUnexpectedEOF
	}
	p.IPv6 = IPv6Header{
		VersionClassFlow: be.Uint32(b),
		PayloadLength:    uint16(end - 40),
		NextHeader:       IPProtocol(b[6]),
		HopLimit:         b[7],
		SrcAddr:          [16]byte(b[8:]),
		DstAddr:          [16]byte(b[24:]),
	}
	p.Protocol = p.IPv6.NextHeader
	b = b[40:end:end]
	p.Payload = b
	for {
		x := p.Payload
		var n int
		switch p.Protocol {
		case IPPROTO_HOPOPTS, IPPROTO_ROUTING, IPPROTO_DSTOPTS, IPPROTO_AH, IPPROTO_FRAGMENT:
			if len(x) < 2 {
				return io.ErrUnexpectedEOF
			}
			n = (int(x[1]) + 1) * 8
			if p.Protocol == IPPROTO_AH {
				n = (int(x[1]) + 2) * 4
				if n < 12 {
					return ErrMalformed
				}
			}
			if p.Protocol == IPPROTO_FRAGMENT {
				n = 8
				p.Fragmented = true
			}
			if n > len(x) {
				return io.ErrUnexpectedEOF
			}
			p.Protocol = IPProtocol(x[0])
			p.Payload = x[n:]
			off := len(b) - len(p.Payload)
			p.IPv6Extensions = b[:off:off]
			if p.Fragmented {
				return nil
			}
		default:
			return p.transport()
		}
	}
}

func (p *Packet) transport() error {
	if p.Fragmented {
		return nil
	}
	b := p.Payload
	switch p.Protocol {
	case IPPROTO_UDP:
		if len(b) < 8 {
			return io.ErrUnexpectedEOF
		}
		n := int(be.Uint16(b[4:]))
		if n < 8 {
			return ErrMalformed
		}
		if n > len(b) {
			return io.ErrUnexpectedEOF
		}
		p.UDP = UDPHeader{
			SrcPort:  be.Uint16(b),
			DstPort:  be.Uint16(b[2:]),
			Length:   uint16(n),
			Checksum: be.Uint16(b[6:]),
		}
		p.Payload = b[8:n:n]
	case IPPROTO_TCP:
		if len(b) < 20 {
			return io.ErrUnexpectedEOF
		}
		n := int(b[12]>>4) * 4
		if n < 20 {
			return ErrMalformed
		}
		if n > len(b) {
			return io.ErrUnexpectedEOF
		}
		p.TCP = TCPHeader{
			SrcPort:        be.Uint16(b),
			DstPort:        be.Uint16(b[2:]),
			Sequence:       be.Uint32(b[4:]),
			Acknowledgment: be.Uint32(b[8:]),
			DataOffset:     uint8(n),
			Flags:          b[13],
			Window:         be.Uint16(b[14:]),
			Checksum:       be.Uint16(b[16:]),
			Urgent:         be.Uint16(b[18:]),
			Options:        b[20:n:n],
		}
		p.Payload = b[n:]
	case IPPROTO_ICMP, IPPROTO_ICMPV6:
		if len(b) < 4 {
			return io.ErrUnexpectedEOF
		}
		p.ICMP = ICMPHeader{b[0], b[1], be.Uint16(b[2:])}
		p.Payload = b[4:]
	}
	return nil
}
