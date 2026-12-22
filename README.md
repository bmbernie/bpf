# bpf

`github.com/bmbernie/bpf` is a small Go library for BSD packet capture and Ethernet frame decoding on macOS and FreeBSD. It wraps `/dev/bpf*` with `NetworkTap` for configuring interfaces, buffer sizes, and BPF filter programs, iterates over captured kernel batches with `Records`, and decodes Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, and ICMP headers with `DecodeEthernet` (zero-copy).

## Examples

### 1. Capture ICMP ping packets

Generate the BPF filter instructions with `tcpdump -ddd`:

```sh
tcpdump -i en0 -ddd 'icmp'
```
```
6
40 0 0 12
21 0 3 2048
48 0 0 23
21 0 1 1
6 0 0 524288
6 0 0 0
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
			if !pkt.Fragmented && pkt.EtherType == bpf.ETHERTYPE_IP && pkt.Protocol == bpf.IPPROTO_ICMP {
				fmt.Printf("ICMP type=%d code=%d %v -> %v\n",
					pkt.ICMP.Type, pkt.ICMP.Code, pkt.IPv4.SrcAddr, pkt.IPv4.DstAddr)
			}
		}
	}
}
```

Output (running `ping -c 2 -q 1.1.1.1`):

```text
ICMP type=8 code=0 [192 168 69 67] -> [1 1 1 1]
ICMP type=0 code=0 [1 1 1 1] -> [192 168 2 183]
ICMP type=8 code=0 [192 168 69 67] -> [1 1 1 1]
ICMP type=0 code=0 [1 1 1 1] -> [192 168 69 67]
```

### 2. Capture DNS traffic (UDP port 53)

Generate the filter:

```sh
tcpdump -i en0 -ddd 'udp port 53'
```

Replace `filter` in the example above with the printed `[]syscall.BpfInsn` instructions:

```go
filter := []syscall.BpfInsn{
	{Code: 40, Jt: 0, Jf: 0, K: 12},
	{Code: 21, Jt: 0, Jf: 6, K: 34525},
	{Code: 48, Jt: 0, Jf: 0, K: 20},
	{Code: 21, Jt: 0, Jf: 15, K: 17},
	{Code: 40, Jt: 0, Jf: 0, K: 54},
	{Code: 21, Jt: 12, Jf: 0, K: 53},
	{Code: 40, Jt: 0, Jf: 0, K: 56},
	{Code: 21, Jt: 10, Jf: 11, K: 53},
	{Code: 21, Jt: 0, Jf: 10, K: 2048},
	{Code: 48, Jt: 0, Jf: 0, K: 23},
	{Code: 21, Jt: 0, Jf: 8, K: 17},
	{Code: 40, Jt: 0, Jf: 0, K: 20},
	{Code: 69, Jt: 6, Jf: 0, K: 8191},
	{Code: 177, Jt: 0, Jf: 0, K: 14},
	{Code: 72, Jt: 0, Jf: 0, K: 14},
	{Code: 21, Jt: 2, Jf: 0, K: 53},
	{Code: 72, Jt: 0, Jf: 0, K: 16},
	{Code: 21, Jt: 0, Jf: 1, K: 53},
	{Code: 6, Jt: 0, Jf: 0, K: 524288},
	{Code: 6, Jt: 0, Jf: 0, K: 0},
}
```

Then inspect `pkt.UDP` inside the `bpf.Records` loop:

```go
if !pkt.Fragmented && pkt.EtherType == bpf.ETHERTYPE_IP && pkt.Protocol == bpf.IPPROTO_UDP {
	fmt.Printf("DNS %v:%d -> %v:%d (%d bytes)\n",
		pkt.IPv4.SrcAddr, pkt.UDP.SrcPort,
		pkt.IPv4.DstAddr, pkt.UDP.DstPort,
		len(pkt.Payload))
}
```

Output (running `dig +short @1.1.1.1 example.com`):

```text
DNS [192 168 69 67]:63640 -> [1 1 1 1]:53 (40 bytes)
DNS [1 1 1 1]:53 -> [192 168 69 67]:63640 (72 bytes)
```

### 3. Capture HTTPS traffic (TCP port 443)

Generate the filter:

```sh
tcpdump -i en0 -ddd 'tcp port 443'
```

Replace `filter` with the printed `[]syscall.BpfInsn` instructions:

```go
filter := []syscall.BpfInsn{
	{Code: 40, Jt: 0, Jf: 0, K: 12},
	{Code: 21, Jt: 0, Jf: 6, K: 34525},
	{Code: 48, Jt: 0, Jf: 0, K: 20},
	{Code: 21, Jt: 0, Jf: 15, K: 6},
	{Code: 40, Jt: 0, Jf: 0, K: 54},
	{Code: 21, Jt: 12, Jf: 0, K: 443},
	{Code: 40, Jt: 0, Jf: 0, K: 56},
	{Code: 21, Jt: 10, Jf: 11, K: 443},
	{Code: 21, Jt: 0, Jf: 10, K: 2048},
	{Code: 48, Jt: 0, Jf: 0, K: 23},
	{Code: 21, Jt: 0, Jf: 8, K: 6},
	{Code: 40, Jt: 0, Jf: 0, K: 20},
	{Code: 69, Jt: 6, Jf: 0, K: 8191},
	{Code: 177, Jt: 0, Jf: 0, K: 14},
	{Code: 72, Jt: 0, Jf: 0, K: 14},
	{Code: 21, Jt: 2, Jf: 0, K: 443},
	{Code: 72, Jt: 0, Jf: 0, K: 16},
	{Code: 21, Jt: 0, Jf: 1, K: 443},
	{Code: 6, Jt: 0, Jf: 0, K: 524288},
	{Code: 6, Jt: 0, Jf: 0, K: 0},
}
```

Then inspect `pkt.TCP`:

```go
if !pkt.Fragmented && pkt.EtherType == bpf.ETHERTYPE_IP && pkt.Protocol == bpf.IPPROTO_TCP {
	fmt.Printf("TCP %v:%d -> %v:%d flags=0x%02x (%d bytes)\n",
		pkt.IPv4.SrcAddr, pkt.TCP.SrcPort,
		pkt.IPv4.DstAddr, pkt.TCP.DstPort,
		pkt.TCP.Flags, len(pkt.Payload))
}
```

Output (running `curl -s -o /dev/null https://example.com`):

```text
TCP [192 168 69 67]:62414 -> [104 20 23 154]:443 flags=0xc2 (0 bytes)
TCP [104 20 23 154]:443 -> [192 168 69 67]:62414 flags=0x52 (0 bytes)
TCP [192 168 69 67]:62414 -> [104 20 23 154]:443 flags=0x10 (0 bytes)
TCP [192 168 69 67]:62414 -> [104 20 23 154]:443 flags=0x18 (321 bytes)
```
```
