//go:build darwin || freebsd

package bpf

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestDevice(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	_, err = configure(f, []Option{Interface("bad\x00name")})
	if !errors.Is(err, unix.EINVAL) || f.Fd() != ^uintptr(0) {
		t.Fatal("option failure did not close descriptor", err)
	}
	f, err = os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	tap := &NetworkTap{f}
	defer tap.Close()
	if err = BufLen(-1)(tap); !errors.Is(err, unix.EINVAL) {
		t.Fatal(err)
	}
	if err = tap.SetFilter(nil); err == nil {
		t.Fatal("expected ioctl failure")
	}
}

func TestABI(t *testing.T) {
	for req, size := range map[uintptr]uintptr{
		unix.BIOCGDLT: unsafe.Sizeof(DatalinkType(0)), unix.BIOCSDLT: unsafe.Sizeof(DatalinkType(0)),
		unix.BIOCGETIF: unsafe.Sizeof(ifreq{}), unix.BIOCSETIF: unsafe.Sizeof(ifreq{}),
		unix.BIOCGRTIMEOUT: unsafe.Sizeof(syscall.Timeval{}), unix.BIOCGBLEN: unsafe.Sizeof(uint32(0)),
		unix.BIOCGSTATS: unsafe.Sizeof(syscall.BpfStat{}), unix.BIOCSETF: unsafe.Sizeof(syscall.BpfProgram{}),
		unix.BIOCVERSION: unsafe.Sizeof(syscall.BpfVersion{}),
	} {
		if req>>16&0x1fff != size {
			t.Fatalf("ioctl %#x size %d", req, size)
		}
	}
}

func batchFixture() []byte {
	var h unix.BpfHdr
	h.Tstamp.Sec = 123
	h.Tstamp.Usec = 500
	h.Hdrlen = uint16(unsafe.Offsetof(h.Hdrlen) + 2)
	h.Caplen = 3
	h.Datalen = 9
	head := unsafe.Slice((*byte)(unsafe.Pointer(&h)), int(h.Hdrlen))
	b := append(head[:len(head):len(head)], 1, 2, 3)
	for len(b)%unix.BPF_ALIGNMENT != 0 {
		b = append(b, 0)
	}
	b = append(b, head...)
	return append(b, 4, 5, 6)
}

func TestRecords(t *testing.T) {
	b := batchFixture()
	count := 0
	for r, err := range Records(b) {
		if err != nil || r.CapturedLength != 3 || r.OriginalLength != 9 || !r.Timestamp.Equal(time.Unix(123, 500000)) || cap(r.Data) != 3 || r.Data[0] != byte(count*3+1) {
			t.Fatal(r, err)
		}
		r.Data[2] = 99
		count++
	}
	if count != 2 || b[len(b)-1] != 99 {
		t.Fatal("expected two borrowed records")
	}
}

func TestRecordErrors(t *testing.T) {
	b := batchFixture()
	oversized := batchFixture()
	var h unix.BpfHdr
	binary.NativeEndian.PutUint32(oversized[unsafe.Offsetof(h.Caplen):], 10)
	for _, tc := range []struct {
		name  string
		batch []byte
		want  error
	}{
		{"short header", b[:1], io.ErrUnexpectedEOF},
		{"short payload", b[:len(b)-1], io.ErrUnexpectedEOF},
		{"zero header length", make([]byte, 40), ErrMalformed},
		{"capture longer than original", oversized, ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var last error
			for _, err := range Records(tc.batch) {
				last = err
			}
			if last != tc.want {
				t.Fatalf("got %v, want %v", last, tc.want)
			}
		})
	}
}

func TestRecordPadding(t *testing.T) {
	b := batchFixture()
	pad := (-len(b)) & (unix.BPF_ALIGNMENT - 1)
	for n := 0; n <= pad; n++ {
		count := 0
		var got error
		for _, err := range Records(append(b, make([]byte, n)...)) {
			if err != nil {
				got = err
				continue
			}
			count++
		}
		var want error
		if n > 0 && n < pad {
			want = io.ErrUnexpectedEOF
		}
		if count != 2 || got != want {
			t.Fatalf("padding %d: got %d records and %v, want 2 and %v", n, count, got, want)
		}
	}
}

func TestRecordsEarlyBreak(t *testing.T) {
	seen := false
	for r, err := range Records(batchFixture()) {
		seen = true
		if err != nil || r.Data[0] != 1 {
			t.Fatal(r, err)
		}
		break
	}
	if !seen {
		t.Fatal("no record yielded")
	}
}

func FuzzRecords(f *testing.F) {
	f.Add(batchFixture())
	f.Fuzz(func(t *testing.T, b []byte) {
		for range Records(b) {
		}
	})
}

// Opt in with an interface name on a host with BPF access. No packets are read.
func TestLiveDevice(t *testing.T) {
	name := os.Getenv("BPF_TEST_INTERFACE")
	if name == "" {
		t.Skip("set BPF_TEST_INTERFACE to exercise kernel ioctls")
	}
	tap, err := NewNetworkTap(BufLen(4096), Interface(name), Immediate())
	if err != nil {
		t.Fatal(err)
	}
	defer tap.Close()
	if got, err := tap.Interface(); err != nil || got != name {
		t.Fatal(got, err)
	}
	if n, err := tap.BufLen(); err != nil || n <= 0 {
		t.Fatal(n, err)
	}
	if _, err := tap.Version(); err != nil {
		t.Fatal(err)
	}
}

func TestReadBatch(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	tap := &NetworkTap{r}
	defer tap.Close()
	frame := wire(udpFrame)
	var h unix.BpfHdr
	h.Hdrlen = uint16(unsafe.Sizeof(h)) + 2
	h.Caplen = uint32(len(frame))
	h.Datalen = h.Caplen
	batch := make([]byte, int(h.Hdrlen)+len(frame))
	copy(batch, unsafe.Slice((*byte)(unsafe.Pointer(&h)), unsafe.Sizeof(h)))
	copy(batch[h.Hdrlen:], frame)
	if _, err = w.Write(batch); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := tap.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	for r, err := range Records(buf[:n]) {
		if err != nil {
			t.Fatal(err)
		}
		p, err := DecodeEthernet(r.Data)
		if err != nil || string(p.Payload) != "abc" || &p.Payload[0] != &buf[n-3] {
			t.Fatal(p, err)
		}
		return
	}
	t.Fatal("empty batch")
}
