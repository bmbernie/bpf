//go:build darwin || freebsd

package bpf

import (
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// NetworkTap owns an open BSD packet filter device.
type NetworkTap struct{ device *os.File }

type Option = func(*NetworkTap) error

// NewNetworkTap applies options in order. Apply BufLen before Interface.
func NewNetworkTap(opts ...Option) (*NetworkTap, error) {
	entries, err := os.ReadDir("/dev")
	if err != nil {
		return nil, err
	}
	var last error
	for _, entry := range entries {
		name := entry.Name()
		suffix, ok := strings.CutPrefix(name, "bpf")
		if !ok {
			continue
		}
		if suffix != "" {
			if _, err := strconv.ParseUint(suffix, 10, 32); err != nil {
				continue
			}
		}
		f, err := os.OpenFile("/dev/"+name, os.O_RDWR, 0)
		if err != nil {
			last = err
			continue
		}
		return configure(f, opts)
	}
	if last == nil {
		last = os.ErrNotExist
	}
	return nil, fmt.Errorf("open BPF device: %w", last)
}

func configure(f *os.File, opts []Option) (*NetworkTap, error) {
	t := &NetworkTap{device: f}
	for _, opt := range opts {
		if opt == nil {
			return nil, errors.Join(unix.EINVAL, t.Close())
		}
		if err := opt(t); err != nil {
			return nil, errors.Join(err, t.Close())
		}
	}
	return t, nil
}

// BufLen requests a read buffer size in bytes before binding the interface.
// Query NetworkTap.BufLen for the actual size selected by the kernel.
func BufLen(n int) Option {
	return func(t *NetworkTap) error {
		_, err := t.SetBufLen(n)
		return err
	}
}

// Interface binds the tap to the named network interface.
func Interface(name string) Option {
	return func(t *NetworkTap) error { return t.SetInterface(name) }
}
func SeeSent(v int) Option               { return func(t *NetworkTap) error { return t.SetSeeSent(v) } }
func Promiscuous() Option                { return func(t *NetworkTap) error { return t.SetPromisc() } }
func Immediate() Option                  { return func(t *NetworkTap) error { return t.SetImmediate(1) } }
func Program(p []syscall.BpfInsn) Option { return func(t *NetworkTap) error { return t.SetFilter(p) } }

func (t *NetworkTap) Close() error { return t.device.Close() }
func (t *NetworkTap) Fd() uintptr  { return t.device.Fd() }

// Read fills a buffer of exactly BufLen bytes with a batch for Records.
func (t *NetworkTap) Read(b []byte) (int, error) { return t.device.Read(b) }

// Control keeps the descriptor open throughout the ioctl, even during Close.
func (t *NetworkTap) ioctl(req uintptr, arg unsafe.Pointer) error {
	c, err := t.device.SyscallConn()
	if err != nil {
		return err
	}
	var errno unix.Errno
	err = c.Control(func(fd uintptr) { _, _, errno = unix.Syscall(unix.SYS_IOCTL, fd, req, uintptr(arg)) })
	if err != nil {
		return err
	}
	if errno != 0 {
		return os.NewSyscallError("ioctl", errno)
	}
	return nil
}

// BSD uses a four-byte unsigned int for these requests, including on LP64.
func (t *NetworkTap) scalar(req uintptr, n int) (int, error) {
	if n < 0 || uint64(n) > math.MaxUint32 {
		return 0, unix.EINVAL
	}
	v := uint32(n)
	if err := t.ioctl(req, unsafe.Pointer(&v)); err != nil {
		return 0, err
	}
	return int(v), nil
}

func (t *NetworkTap) BufLen() (int, error)         { return t.scalar(unix.BIOCGBLEN, 0) }
func (t *NetworkTap) SetBufLen(n int) (int, error) { return t.scalar(unix.BIOCSBLEN, n) }

func (t *NetworkTap) Datalink() (DatalinkType, error) {
	var link DatalinkType
	err := t.ioctl(unix.BIOCGDLT, unsafe.Pointer(&link))
	return link, err
}

func (t *NetworkTap) SetDatalink(link DatalinkType) (DatalinkType, error) {
	if err := t.ioctl(unix.BIOCSDLT, unsafe.Pointer(&link)); err != nil {
		return 0, err
	}
	return link, nil
}

func (t *NetworkTap) HeaderComplete() (int, error) { return t.scalar(unix.BIOCGHDRCMPLT, 0) }
func (t *NetworkTap) SeeSent() (int, error)        { return t.scalar(unix.BIOCGSEESENT, 0) }
func (t *NetworkTap) SetImmediate(n int) error     { _, err := t.scalar(unix.BIOCIMMEDIATE, n); return err }
func (t *NetworkTap) SetHeaderComplete(n int) error {
	_, err := t.scalar(unix.BIOCSHDRCMPLT, n)
	return err
}
func (t *NetworkTap) SetSeeSent(n int) error { _, err := t.scalar(unix.BIOCSSEESENT, n); return err }
func (t *NetworkTap) Flush() error           { return t.ioctl(unix.BIOCFLUSH, nil) }

// SetPromisc enables promiscuous mode.
func (t *NetworkTap) SetPromisc() error { return t.ioctl(unix.BIOCPROMISC, nil) }

// Only ifr_name is used. Reserve the remaining bytes encoded by _IOR.
type ifreq struct {
	Name [unix.IFNAMSIZ]byte
	Data [(unix.BIOCGETIF>>16)&0x1fff - unix.IFNAMSIZ]byte
}

// Interface returns the bound name.
func (t *NetworkTap) Interface() (string, error) {
	var r ifreq
	if err := t.ioctl(unix.BIOCGETIF, unsafe.Pointer(&r)); err != nil {
		return "", err
	}
	return unix.ByteSliceToString(r.Name[:]), nil
}

// SetInterface binds the tap to the named network interface.
func (t *NetworkTap) SetInterface(name string) error {
	var r ifreq
	if len(name) == 0 || len(name) >= len(r.Name) || strings.IndexByte(name, 0) >= 0 {
		return unix.EINVAL
	}
	copy(r.Name[:], name)
	return t.ioctl(unix.BIOCSETIF, unsafe.Pointer(&r))
}

func (t *NetworkTap) Timeout() (*syscall.Timeval, error) {
	var tv syscall.Timeval
	if err := t.ioctl(unix.BIOCGRTIMEOUT, unsafe.Pointer(&tv)); err != nil {
		return nil, err
	}
	return &tv, nil
}

// SetTimeout sets the read timeout for the tap.
func (t *NetworkTap) SetTimeout(tv *syscall.Timeval) error {
	if tv == nil {
		return unix.EINVAL
	}
	return t.ioctl(unix.BIOCSRTIMEOUT, unsafe.Pointer(tv))
}
func (t *NetworkTap) Stats() (*syscall.BpfStat, error) {
	var s syscall.BpfStat
	if err := t.ioctl(unix.BIOCGSTATS, unsafe.Pointer(&s)); err != nil {
		return nil, err
	}
	return &s, nil
}

// SetFilter installs instructions. An empty program clears the filter.
func (t *NetworkTap) SetFilter(i []syscall.BpfInsn) error {
	if uint64(len(i)) > math.MaxUint32 {
		return unix.EINVAL
	}
	var p syscall.BpfProgram
	if len(i) > 0 {
		if _, err := t.Version(); err != nil {
			return err
		}
		p.Len = uint32(len(i))
		p.Insns = &i[0]
	}
	return t.ioctl(unix.BIOCSETF, unsafe.Pointer(&p))
}
func (t *NetworkTap) Version() (*syscall.BpfVersion, error) {
	var v syscall.BpfVersion
	if err := t.ioctl(unix.BIOCVERSION, unsafe.Pointer(&v)); err != nil {
		return nil, err
	}
	if v.Major != unix.BPF_MAJOR_VERSION || v.Minor < unix.BPF_MINOR_VERSION {
		return nil, unix.EINVAL
	}
	return &v, nil
}
