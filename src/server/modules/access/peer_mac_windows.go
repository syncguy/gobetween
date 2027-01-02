//go:build windows

package access

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"
)

var (
	systemSendARP = sync.OnceValue(func() *syscall.LazyProc {
		// Resolve from the real system directory (not cwd/executable dir).
		getDir := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW")
		var path [32768]uint16
		n, _, _ := getDir.Call(uintptr(unsafe.Pointer(&path[0])), uintptr(len(path)))
		if n == 0 || n >= uintptr(len(path)) {
			return nil
		}
		proc := syscall.NewLazyDLL(filepath.Join(syscall.UTF16ToString(path[:n]), "iphlpapi.dll")).NewProc("SendARP")
		if proc.Find() != nil {
			return nil
		}
		return proc
	})
	// Bound concurrent Windows neighbour lookups. Exhaustion is a denial,
	// not permission to skip the check.
	macSlots = make(chan struct{}, 8)
)

// PeerMAC returns the OS's IPv4 neighbour mapping for a directly connected
// peer, not a cryptographically authenticated identity or a packet's MAC.
// Unsupported routes, loopback, unavailable neighbours and errors return nil.
func PeerMAC(conn net.Conn) net.HardwareAddr {
	local, lok := conn.LocalAddr().(*net.TCPAddr)
	remote, rok := conn.RemoteAddr().(*net.TCPAddr)
	if !lok || !rok {
		return nil
	}
	src, dst := local.IP.To4(), remote.IP.To4()
	if src == nil || dst == nil || !net.IP(dst).IsGlobalUnicast() ||
		net.IP(dst).IsLoopback() || net.IP(src).Equal(dst) {
		return nil
	}
	select {
	case macSlots <- struct{}{}:
		defer func() { <-macSlots }()
	default:
		return nil
	}
	if !onLinkIPv4(src, dst) {
		return nil
	}
	sendARP := systemSendARP()
	if sendARP == nil {
		return nil
	}
	// IPAddr is an IPv4 address in network byte order, represented as a
	// little-endian DWORD on Windows. The output must hold two ULONGs.
	var mac [2]uint32
	length := uint32(8)
	status, _, _ := sendARP.Call(
		uintptr(binary.LittleEndian.Uint32(dst)),
		uintptr(binary.LittleEndian.Uint32(src)),
		uintptr(unsafe.Pointer(&mac[0])),
		uintptr(unsafe.Pointer(&length)),
	)
	if status != 0 || length != 6 {
		return nil
	}
	b := make(net.HardwareAddr, 8)
	binary.LittleEndian.PutUint32(b[:4], mac[0])
	binary.LittleEndian.PutUint32(b[4:], mac[1])
	return b[:6]
}

func onLinkIPv4(src, dst net.IP) bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			n, ok := addr.(*net.IPNet)
			if ok && n.IP.To4() != nil && n.IP.Equal(src) && n.Contains(dst) {
				return true
			}
		}
	}
	return false
}
