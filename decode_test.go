package bpf

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

func wire(s string) []byte {
	b, err := hex.DecodeString("00112233445566778899aabb" + s)
	if err != nil {
		panic(err)
	}
	return b
}

const udpFrame = "88a800018100002a0800" + "460000230001400040110000c0000201c0000202" + "01020304" + "00351388000b0000" + "616263"
const tcpFrame = "86dd" + "6000000000210040" + "00000000000000000000000000000001" + "00000000000000000000000000000002" + "0600000000000000" + "005001bb000000010000000260121000abcd000001010101ff"
const arpFrame = "0806000108000604000166778899aabbc0000201000000000000c0000202"

func TestUDP(t *testing.T) {
	b := append(wire(udpFrame), 0, 0)
	p, err := DecodeEthernet(b)
	if err != nil || p.Ethernet.DstMacAddr[0] != 0 || p.Ethernet.SrcMacAddr[0] != 0x66 || p.Ethernet.EtherType != 0x88a8 || len(p.VLANs) != 8 || p.EtherType != ETHERTYPE_IP || p.IPv4.SrcAddr != [4]byte{192, 0, 2, 1} || len(p.IPv4Options) != 4 || p.UDP.SrcPort != 53 || p.UDP.DstPort != 5000 || string(p.Payload) != "abc" {
		t.Fatal(p, err)
	}
	for _, s := range [][]byte{p.VLANs, p.IPv4Options, p.Payload} {
		if cap(s) != len(s) || !bytes.Contains(b, s) {
			t.Fatal("invalid view")
		}
	}
	b[len(b)-3] = 'z'
	if string(p.Payload) != "abz" {
		t.Fatal("copied payload")
	}
	if n := testing.AllocsPerRun(1000, func() { _, _ = DecodeEthernet(b) }); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}

func TestOtherLayers(t *testing.T) {
	p, err := DecodeEthernet(wire(tcpFrame))
	if err != nil || p.IPv6.DstAddr[15] != 2 || len(p.IPv6Extensions) != 8 || p.TCP.DstPort != 443 || p.TCP.Flags != 0x12 || len(p.TCP.Options) != 4 || !bytes.Equal(p.Payload, []byte{255}) {
		t.Fatal(p, err)
	}
	p, err = DecodeEthernet(wire(arpFrame))
	if err != nil || p.ARP.Operation != 1 || !bytes.Equal(p.ARP.TargetProtocol, []byte{192, 0, 2, 2}) {
		t.Fatal(p, err)
	}
	p, err = DecodeEthernet(wire("08004500001c000000004001000000000000000000000800123400010002"))
	if err != nil || p.ICMP.Type != 8 || p.ICMP.Checksum != 0x1234 || len(p.Payload) != 4 {
		t.Fatal(p, err)
	}
	b := wire(tcpFrame)
	b[20] = byte(IPPROTO_ICMPV6)
	b[54] = 128
	p, err = DecodeEthernet(b)
	if err != nil || p.ICMP.Type != 128 {
		t.Fatal(p, err)
	}
	b[20] = byte(IPPROTO_FRAGMENT)
	p, err = DecodeEthernet(b)
	if err != nil || !p.Fragmented || len(p.Payload) != 25 {
		t.Fatal(p, err)
	}
	b = wire(udpFrame)
	b[28] = 0x20
	p, err = DecodeEthernet(b)
	if err != nil || !p.Fragmented || p.UDP.SrcPort != 0 || len(p.Payload) != 11 {
		t.Fatal(p, err)
	}
}

func TestInvalidFrames(t *testing.T) {
	for _, s := range []string{udpFrame, tcpFrame, arpFrame} {
		b := wire(s)
		for n := 0; n < len(b); n++ {
			if _, err := DecodeEthernet(b[:n]); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("length %d: %v", n, err)
			}
		}
	}
	for _, tc := range []struct {
		s      string
		offset int
		v      byte
	}{{udpFrame, 22, 0x44}, {udpFrame, 25, 0}, {udpFrame, 51, 7}, {tcpFrame, 74, 0x40}, {arpFrame, 18, 0}} {
		b := wire(tc.s)
		b[tc.offset] = tc.v
		if _, err := DecodeEthernet(b); !errors.Is(err, ErrMalformed) {
			t.Fatal(tc, err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	for _, s := range []string{udpFrame, tcpFrame, arpFrame} {
		f.Add(wire(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = DecodeEthernet(b) })
}

func BenchmarkDecode(b *testing.B) {
	frame := wire(udpFrame)
	b.ReportAllocs()
	for b.Loop() {
		_, _ = DecodeEthernet(frame)
	}
}
