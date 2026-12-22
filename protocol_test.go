package bpf

import (
	"fmt"
	"runtime"
	"testing"
)

func TestProtocolNames(t *testing.T) {
	for _, tc := range []struct {
		value fmt.Stringer
		want  string
	}{
		{DLT_EN10MB, "Ethernet"}, {DLT_IEEE802_11_RADIO, "Radiotap"},
		{DLT_PKTAP, "Apple PKTAP"}, {DatalinkType(65537), "DatalinkType(65537)"},
		{ETHERTYPE_LLDP, "LLDP"}, {ETHERTYPE_WOL, "Wake-on-LAN"},
		{EtherType(0xab), "0x00ab"}, {IPPROTO_TCP, "TCP"},
		{IPPROTO_HOPOPTS, "Hop-by-Hop Options"}, {IPProtocol(253), "IPProtocol(253)"},
	} {
		if got := tc.value.String(); got != tc.want {
			t.Errorf("%T: got %q, want %q", tc.value, got, tc.want)
		}
	}
}

func TestPacketIdentifiers(t *testing.T) {
	p, err := DecodeEthernet(wire(udpFrame))
	if err != nil || p.Ethernet.EtherType != ETHERTYPE_SVLAN || p.IPv4.Protocol != IPPROTO_UDP || p.Protocol != IPPROTO_UDP {
		t.Fatal(p, err)
	}
	p, err = DecodeEthernet(wire(tcpFrame))
	if err != nil || p.IPv6.NextHeader != IPPROTO_HOPOPTS || p.Protocol != IPPROTO_TCP {
		t.Fatal(p, err)
	}
	p, err = DecodeEthernet(wire(arpFrame))
	if err != nil || p.ARP.ProtocolType != ETHERTYPE_IP {
		t.Fatal(p, err)
	}
	p, err = DecodeEthernet(wire("88cc0102"))
	if err != nil || p.EtherType != ETHERTYPE_LLDP || len(p.Payload) != 2 {
		t.Fatal(p, err)
	}
}

func TestPKTAP(t *testing.T) {
	want := DatalinkType(258)
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		want = 149
	}
	if DLT_PKTAP != want {
		t.Fatalf("PKTAP: got %d, want %d", DLT_PKTAP, want)
	}
}
