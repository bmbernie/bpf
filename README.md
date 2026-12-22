# bpf

Go 1.26+ library for classic BSD packet capture on macOS and FreeBSD.
Ethernet decoding works independently on other platforms. No libpcap or
CGO is required.

## Reading a batch

The process needs access to a BPF device. Apply buffer size changes before
binding the interface. Use a separate buffer per concurrent reader.

```go
func readBatch(name string, handle func(bpf.Record, bpf.Packet)) error {
    tap, err := bpf.NewNetworkTap(bpf.Interface(name), bpf.Immediate())
    if err != nil {
        return err
    }
    defer tap.Close()
    link, err := tap.Datalink()
    if err != nil {
        return err
    }
    if link != bpf.DLT_EN10MB {
        return fmt.Errorf("expected Ethernet, got link type %d", link)
    }
    size, err := tap.BufLen()
    if err != nil {
        return err
    }
    buf := make([]byte, size)
    n, readErr := tap.Read(buf)
    for record, err := range bpf.Records(buf[:n]) {
        if err != nil {
            return err
        }
        packet, err := bpf.DecodeEthernet(record.Data)
        if err != nil {
            return err
        }
        handle(record, packet)
    }
    return readErr
}
```

Import `fmt` and `github.com/bmbernie/bpf`. For continuous capture, repeat
the read and iteration using the same buffer. Record data, VLAN tags, ARP
addresses, options, extension headers and payloads borrow the input. Copy
any bytes you need to keep before the next read. Fixed header fields are
values in host byte order.

The decoder accepts stacked VLANs, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP and
UDP. ICMP payload starts after the four common bytes. Unknown protocols
and IP fragments retain uninterpreted payload. The decoder skips common
IPv6 extension headers. It does not reassemble fragments, validate checksums
or support IPv6 jumbograms. A short capture can return io.ErrUnexpectedEOF.
Use Record.OriginalLength and Record.CapturedLength to detect truncation.

## Updating from the original API

Close now returns an error. EthernetHdr uses destination first and a uint16
EtherType. IPv4Header replaces the old 24-byte placeholder. Existing option
calls still work. Legacy descriptor arguments are ignored.

## Checks

Run `go test -race ./...`, `go vet ./...` and `go test -bench=. -benchmem`.
On a machine with device access, `BPF_TEST_INTERFACE=en0 go test -run TestLiveDevice`
checks binding and kernel settings without reading packets.
