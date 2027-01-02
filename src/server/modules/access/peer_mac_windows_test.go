//go:build windows

package access

import (
	"net"
	"testing"
)

func TestWindowsMACResolver(t *testing.T) {
	if proc := systemSendARP(); proc == nil || proc.Find() != nil {
		t.Fatal("could not resolve SendARP from the Windows system directory")
	}
	// A real local TCP connection has no Ethernet neighbour. No MAC may
	// be returned from the host's other interfaces or a default router.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if mac := PeerMAC(conn); mac != nil {
		t.Fatalf("loopback acquired a MAC: %v", mac)
	}
	t.Log("System-directory SendARP resolved; loopback fail-closed")
}
