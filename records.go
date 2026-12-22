//go:build darwin || freebsd

package bpf

import (
	"io"
	"iter"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Record is a capture from one BPF read. Data borrows the read buffer.
type Record struct {
	Timestamp                      time.Time
	CapturedLength, OriginalLength uint32
	Data                           []byte
}

// Records iterates over one native BPF batch. Final padding may be absent or complete.
// A malformed record ends iteration with an error.
func Records(batch []byte) iter.Seq2[Record, error] {
	return func(yield func(Record, error) bool) {
		b := batch
		for len(b) > 0 {
			var h unix.BpfHdr
			// The kernel may start packet bytes inside the Go struct's tail padding.
			const size = unsafe.Offsetof(h.Hdrlen) + unsafe.Sizeof(h.Hdrlen)
			if len(b) < int(size) {
				yield(Record{}, io.ErrUnexpectedEOF)
				return
			}
			copy(unsafe.Slice((*byte)(unsafe.Pointer(&h)), size), b)
			start := int(h.Hdrlen)
			if start < int(size) || h.Caplen > h.Datalen {
				yield(Record{}, ErrMalformed)
				return
			}
			if start > len(b) || uint64(h.Caplen) > uint64(len(b)-start) {
				yield(Record{}, io.ErrUnexpectedEOF)
				return
			}
			end := start + int(h.Caplen)
			if !yield(Record{time.Unix(int64(h.Tstamp.Sec), int64(h.Tstamp.Usec)*1000), h.Caplen, h.Datalen, b[start:end:end]}, nil) {
				return
			}
			pad := (-end) & (unix.BPF_ALIGNMENT - 1)
			remaining := len(b) - end
			if remaining == 0 || remaining == pad {
				return
			}
			if remaining < pad {
				yield(Record{}, io.ErrUnexpectedEOF)
				return
			}
			b = b[end+pad:]
		}
	}
}
