# bpf

`github.com/bmbernie/bpf` is a small Go library for BSD packet capture and Ethernet frame decoding on macOS and FreeBSD. It wraps `/dev/bpf*` with `NetworkTap` for configuring interfaces, buffer sizes, and BPF filter programs, iterates over captured kernel batches with `Records`, and decodes Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, and ICMP headers with `DecodeEthernet` without copying packet bytes.

## Examples

### 1. Capture ICMP ping packets

Generate the BPF filter instructions with `tcpdump -ddd`:

```sh
tcpdump -i en0 -ddd 'icmp'
```

Save the output as a `[]syscall.BpfInsn` slice and pass it to `bpf.Program`:

```go
package main

import (
	"fmt"
	"log"
	"syscall"

	"github.com/bmbernie/bpf"
)

func main() {
	// Output from: tcpdump -i en0 -ddd 'icmp'
	filter := []syscall.BpfInsn{
		{Code: 0x28, Jt: 0, Jf: 0, K: 0x0000000c}, // ldh [12]
		{Code: 0x15, Jt: 0, Jf: 3, K: 0x00000800}, // jeq #0x800 (IPv4)
		{Code: 0x30, Jt: 0, Jf: 0, K: 0x00000017}, // ldb [23] (IP proto)
		{Code: 0x15, Jt: 0, Jf: 1, K: 0x00000001}, // jeq #1 (ICMP)
		{Code: 0x06, Jt: 0, Jf: 0, K: 0x00040000}, // ret #262144
		{Code: 0x06, Jt: 0, Jf: 0, K: 0x00000000}, // ret #0
	}

	tap, err := bpf.NewNetworkTap(
		bpf.BufLen(4096),
		bpf.Interface("en0"),
		bpf.Immediate(),
		bpf.Program(filter),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer tap.Close()

	size, err := tap.BufLen()
	if err != nil {
		log.Fatal(err)
	}
	buf := make([]byte, size)

	for {
		n, err := tap.Read(buf)
		if err != nil {
			log.Fatal(err)
		}
		for rec, err := range bpf.Records(buf[:n]) {
			if err != nil {
				log.Fatal(err)
			}
			pkt, err := bpf.DecodeEthernet(rec.Data)
			if err != nil {
				continue
			}
			fmt.Printf("ICMP type=%d code=%d %v -> %v\n",
				pkt.ICMP.Type, pkt.ICMP.Code, pkt.IPv4.SrcAddr, pkt.IPv4.DstAddr)
		}
	}
}
```

### 2. Capture DNS traffic (UDP port 53)

Generate the filter:

```sh
tcpdump -i en0 -ddd 'udp port 53'
```

Replace `filter` in the example above with the printed `[]syscall.BpfInsn` instructions, then inspect `pkt.UDP` inside the `bpf.Records` loop:

```go
if !pkt.Fragmented && pkt.EtherType == bpf.ETHERTYPE_IP && pkt.Protocol == bpf.IPPROTO_UDP {
	fmt.Printf("DNS %v:%d -> %v:%d (%d bytes)\n",
		pkt.IPv4.SrcAddr, pkt.UDP.SrcPort,
		pkt.IPv4.DstAddr, pkt.UDP.DstPort,
		len(pkt.Payload))
}
```

### 3. Capture HTTPS traffic (TCP port 443)

Generate the filter:

```sh
tcpdump -i en0 -ddd 'tcp port 443'
```

Replace `filter` with the printed `[]syscall.BpfInsn` instructions, then inspect `pkt.TCP`:

```go
if !pkt.Fragmented && pkt.EtherType == bpf.ETHERTYPE_IP && pkt.Protocol == bpf.IPPROTO_TCP {
	fmt.Printf("TCP %v:%d -> %v:%d flags=0x%02x (%d bytes)\n",
		pkt.IPv4.SrcAddr, pkt.TCP.SrcPort,
		pkt.IPv4.DstAddr, pkt.TCP.DstPort,
		pkt.TCP.Flags, len(pkt.Payload))
}
```
