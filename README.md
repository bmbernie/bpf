# bpf

`github.com/bmbernie/bpf` is a small Go library for BSD packet capture and Ethernet frame decoding on macOS and FreeBSD. It wraps `/dev/bpf*` with `NetworkTap` for configuring interfaces, buffer sizes, and BPF filter programs, iterates over captured kernel batches with `Records`, and decodes Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, and ICMP headers with `DecodeEthernet` (zero-copy).

## Examples

### 1. Capture ICMP ping packets

Generate the BPF filter instructions in hex struct format with `tcpdump -dd` (add `-d` separately if you also want the human-readable disassembly):

```sh
sudo tcpdump -i en0 -dd 'icmp'
```

```text
{ 0x28, 0, 0, 0x0000000c },
{ 0x15, 0, 3, 0x00000800 },
{ 0x30, 0, 0, 0x00000017 },
{ 0x15, 0, 1, 0x00000001 },
{ 0x6, 0, 0, 0x00080000 },
{ 0x6, 0, 0, 0x00000000 },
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
	// Output from: sudo tcpdump -i en0 -dd 'icmp'
	filter := []syscall.BpfInsn{
		{Code: 0x28, Jt: 0, Jf: 0, K: 0x0000000c}, // ldh [12]
		{Code: 0x15, Jt: 0, Jf: 3, K: 0x00000800}, // jeq #0x800 (IPv4)
		{Code: 0x30, Jt: 0, Jf: 0, K: 0x00000017}, // ldb [23] (IP proto)
		{Code: 0x15, Jt: 0, Jf: 1, K: 0x00000001}, // jeq #1 (ICMP)
		{Code: 0x06, Jt: 0, Jf: 0, K: 0x00080000}, // ret #524288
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
ICMP type=8 code=0 [192 168 69 27] -> [1 1 1 1]
ICMP type=0 code=0 [1 1 1 1] -> [192 168 69 27]
ICMP type=8 code=0 [192 168 69 27] -> [1 1 1 1]
ICMP type=0 code=0 [1 1 1 1] -> [192 168 69 27]
```

### 2. Capture DNS traffic (UDP port 53)

Generate the filter:

```sh
sudo tcpdump -i en0 -dd 'udp port 53'
```

Replace `filter` in the example above with the printed `[]syscall.BpfInsn` instructions:

```go
// Output from: sudo tcpdump -i en0 -dd 'udp port 53'
filter := []syscall.BpfInsn{
	{Code: 0x28, Jt:  0, Jf:  0, K: 0x0000000c}, // ldh [12]
	{Code: 0x15, Jt:  0, Jf:  6, K: 0x000086dd}, // jeq #0x86dd (IPv6)
	{Code: 0x30, Jt:  0, Jf:  0, K: 0x00000014}, // ldb [20] (IPv6 next header)
	{Code: 0x15, Jt:  0, Jf: 15, K: 0x00000011}, // jeq #17 (UDP)
	{Code: 0x28, Jt:  0, Jf:  0, K: 0x00000036}, // ldh [54] (src port)
	{Code: 0x15, Jt: 12, Jf:  0, K: 0x00000035}, // jeq #53
	{Code: 0x28, Jt:  0, Jf:  0, K: 0x00000038}, // ldh [56] (dst port)
	{Code: 0x15, Jt: 10, Jf: 11, K: 0x00000035}, // jeq #53
	{Code: 0x15, Jt:  0, Jf: 10, K: 0x00000800}, // jeq #0x800 (IPv4)
	{Code: 0x30, Jt:  0, Jf:  0, K: 0x00000017}, // ldb [23] (IP proto)
	{Code: 0x15, Jt:  0, Jf:  8, K: 0x00000011}, // jeq #17 (UDP)
	{Code: 0x28, Jt:  0, Jf:  0, K: 0x00000014}, // ldh [20] (flags/frag offset)
	{Code: 0x45, Jt:  6, Jf:  0, K: 0x00001fff}, // jset #0x1fff (fragmented)
	{Code: 0xb1, Jt:  0, Jf:  0, K: 0x0000000e}, // ldxb 4*([14]&0xf) (IPv4 hdr len)
	{Code: 0x48, Jt:  0, Jf:  0, K: 0x0000000e}, // ldh [x+14] (src port)
	{Code: 0x15, Jt:  2, Jf:  0, K: 0x00000035}, // jeq #53
	{Code: 0x48, Jt:  0, Jf:  0, K: 0x00000010}, // ldh [x+16] (dst port)
	{Code: 0x15, Jt:  0, Jf:  1, K: 0x00000035}, // jeq #53
	{Code: 0x06, Jt:  0, Jf:  0, K: 0x00080000}, // ret #524288
	{Code: 0x06, Jt:  0, Jf:  0, K: 0x00000000}, // ret #0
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
DNS [192 168 69 27]:63640 -> [1 1 1 1]:53 (40 bytes)
DNS [1 1 1 1]:53 -> [192 168 69 27]:63640 (72 bytes)
```

### 3. Capture HTTPS traffic (TCP port 443)

Generate the filter:

```sh
sudo tcpdump -i en0 -dd 'tcp port 443'
```

Replace `filter` with the printed `[]syscall.BpfInsn` instructions:

```go
// Output from: sudo tcpdump -i en0 -dd 'tcp port 443'
filter := []syscall.BpfInsn{
	{Code: 0x28, Jt:  0, Jf:  0, K: 0x0000000c}, // ldh [12]
	{Code: 0x15, Jt:  0, Jf:  6, K: 0x000086dd}, // jeq #0x86dd (IPv6)
	{Code: 0x30, Jt:  0, Jf:  0, K: 0x00000014}, // ldb [20] (IPv6 next header)
	{Code: 0x15, Jt:  0, Jf: 15, K: 0x00000006}, // jeq #6 (TCP)
	{Code: 0x28, Jt:  0, Jf:  0, K: 0x00000036}, // ldh [54] (src port)
	{Code: 0x15, Jt: 12, Jf:  0, K: 0x000001bb}, // jeq #443
	{Code: 0x28, Jt:  0, Jf:  0, K: 0x00000038}, // ldh [56] (dst port)
	{Code: 0x15, Jt: 10, Jf: 11, K: 0x000001bb}, // jeq #443
	{Code: 0x15, Jt:  0, Jf: 10, K: 0x00000800}, // jeq #0x800 (IPv4)
	{Code: 0x30, Jt:  0, Jf:  0, K: 0x00000017}, // ldb [23] (IP proto)
	{Code: 0x15, Jt:  0, Jf:  8, K: 0x00000006}, // jeq #6 (TCP)
	{Code: 0x28, Jt:  0, Jf:  0, K: 0x00000014}, // ldh [20] (flags/frag offset)
	{Code: 0x45, Jt:  6, Jf:  0, K: 0x00001fff}, // jset #0x1fff (fragmented)
	{Code: 0xb1, Jt:  0, Jf:  0, K: 0x0000000e}, // ldxb 4*([14]&0xf) (IPv4 hdr len)
	{Code: 0x48, Jt:  0, Jf:  0, K: 0x0000000e}, // ldh [x+14] (src port)
	{Code: 0x15, Jt:  2, Jf:  0, K: 0x000001bb}, // jeq #443
	{Code: 0x48, Jt:  0, Jf:  0, K: 0x00000010}, // ldh [x+16] (dst port)
	{Code: 0x15, Jt:  0, Jf:  1, K: 0x000001bb}, // jeq #443
	{Code: 0x06, Jt:  0, Jf:  0, K: 0x00080000}, // ret #524288
	{Code: 0x06, Jt:  0, Jf:  0, K: 0x00000000}, // ret #0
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
TCP [192 168 69 27]:62414 -> [104 20 23 154]:443 flags=0xc2 (0 bytes)
TCP [104 20 23 154]:443 -> [192 168 69 27]:62414 flags=0x52 (0 bytes)
TCP [192 168 69 27]:62414 -> [104 20 23 154]:443 flags=0x10 (0 bytes)
TCP [192 168 69 27]:62414 -> [104 20 23 154]:443 flags=0x18 (321 bytes)
```
