package test

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yyyar/gobetween/config"
	"github.com/yyyar/gobetween/manager"
	"github.com/yyyar/gobetween/utils/codec"
)

// These cases describe the existing 0.8.1-extended startup behavior, not the
// proposed strict global access policy. Each fixture runs in a separate
// process because Initialize owns process-wide state and listeners.
func TestLegacyDefaultsAccess(t *testing.T) {
	type scenario struct {
		name, global, local, effective string
	}
	cases := []scenario{
		{"inherit_deny", "deny", "", "deny"},
		{"inherit_allow", "allow", "", "allow"},
		{"local_allow_overrides_default", "deny", "allow", "allow"},
		{"local_deny_overrides_default", "allow", "deny", "deny"},
		{"local_without_default", "", "deny", "deny"},
		{"without_access", "", "", ""},
	}
	const env = "GOBETWEEN_LEGACY_ACCESS_FIXTURE"
	if selected := os.Getenv(env); selected != "" {
		parts := strings.Split(selected, ":")
		if len(parts) != 2 {
			t.Fatal("invalid fixture")
		}
		for _, tc := range cases {
			if tc.name == parts[1] {
				runLegacyAccess(t, parts[0], tc.global, tc.local, tc.effective)
				return
			}
		}
		t.Fatal("unknown fixture")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"toml", "json"} {
		for _, tc := range cases {
			t.Run(format+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, exe, "-test.run=^TestLegacyDefaultsAccess$", "-test.v")
				cmd.Env = append(os.Environ(), env+"="+format+":"+tc.name)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("fixture %s: %v\n%s", tc.name, err, out)
				}
				t.Logf("%s", out)
			})
		}
	}
}

// Synthetic loopback-only backends; no external hosts or production config.
func runLegacyAccess(t *testing.T, format, global, local, effective string) {
	t.Helper()
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	var accepted atomic.Int32
	const greeting = "legacy-acl-ok"
	go func() {
		for {
			conn, err := backend.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = io.WriteString(conn, greeting)
			_ = conn.Close()
		}
	}()

	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bind := reservation.Addr().String()
	_ = reservation.Close()

	// Both fixtures exercise first-match ordering, not merely the default.
	rules := func(mode string) (string, string) {
		if mode == "allow" {
			return "allow 127.0.0.1", "deny 127.0.0.1"
		}
		return "deny 127.0.0.1", "allow 127.0.0.1"
	}
	var data string
	switch format {
	case "toml":
		data = "[defaults]\n"
		block := func(section, mode string) string {
			a, b := rules(mode)
			return fmt.Sprintf("[%s]\ndefault = \"deny\"\nrules = [%q, %q]\n", section, a, b)
		}
		if global != "" {
			data += block("defaults.access", global)
		}
		data += fmt.Sprintf("[servers.lab]\nbind = %q\nprotocol = \"tcp\"\n", bind)
		if local != "" {
			data += block("servers.lab.access", local)
		}
		data += fmt.Sprintf("[servers.lab.discovery]\nkind = \"static\"\nstatic_list = [%q]\n", backend.Addr().String())
	case "json":
		block := func(mode string) string {
			a, b := rules(mode)
			return fmt.Sprintf("\"access\":{\"default\":\"deny\",\"rules\":[%q,%q]}", a, b)
		}
		data = "{\"defaults\":{"
		if global != "" {
			data += block(global)
		}
		data += fmt.Sprintf("},\"servers\":{\"lab\":{\"bind\":%q,\"protocol\":\"tcp\",", bind)
		if local != "" {
			data += block(local) + ","
		}
		data += fmt.Sprintf("\"discovery\":{\"kind\":\"static\",\"static_list\":[%q]}}}}", backend.Addr().String())
	default:
		t.Fatal("unknown config format")
	}

	var cfg config.Config
	if err := codec.Decode(data, &cfg, format); err != nil {
		t.Fatal(err)
	}
	manager.Initialize(cfg)
	server, ok := manager.Get("lab").(config.Server)
	if !ok {
		t.Fatal("server did not start")
	}
	if effective == "" {
		if server.Access != nil {
			t.Fatal("effective ACL differs: expected no access configuration")
		}
	} else {
		a, b := rules(effective)
		if server.Access == nil || server.Access.Default != "deny" ||
			len(server.Access.Rules) != 2 || server.Access.Rules[0] != a || server.Access.Rules[1] != b {
			t.Fatal("effective ACL differs: wrong inheritance/override")
		}
	}

	readGreeting := func() (string, error) {
		conn, err := net.DialTimeout("tcp", bind, 500*time.Millisecond)
		if err != nil {
			return "", err
		}
		defer conn.Close()
		if err := conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			return "", err
		}
		buf := make([]byte, len(greeting))
		n, err := io.ReadFull(conn, buf)
		return string(buf[:n]), err
	}
	if effective == "deny" {
		// TCP must have been accepted, then rejected without contacting backend.
		conn, err := net.DialTimeout("tcp", bind, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1)
		n, err := conn.Read(buf)
		if n != 0 || err == nil {
			t.Fatal("denied connection received backend data")
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("denied connection was not closed")
		}
		if accepted.Load() != 0 {
			t.Fatal("denied connection reached backend")
		}
		return
	}
	// Backend discovery starts asynchronously. Allow a bounded startup window.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, err := readGreeting()
		if err == nil && data == greeting && accepted.Load() > 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("allowed connection did not receive backend greeting")
}
