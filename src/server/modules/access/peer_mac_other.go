//go:build !windows

package access

import "net"

// MAC-qualified rules fail closed on platforms without a verified resolver.
// IP-only rules never call this function.
func PeerMAC(conn net.Conn) net.HardwareAddr { return nil }
