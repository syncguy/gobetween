package test

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/yyyar/gobetween/config"
	"github.com/yyyar/gobetween/manager"
	"github.com/yyyar/gobetween/metrics"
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
		{"inherit_default_deny_no_match", "fallback_deny", "", "fallback_deny"},
		{"inherit_default_allow_no_match", "fallback_allow", "", "fallback_allow"},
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

	// Exercise first-match ordering and both fallback decisions when no rule matches.
	acl := func(mode string) config.AccessConfig {
		if strings.HasPrefix(mode, "fallback_") {
			return config.AccessConfig{
				Default: strings.TrimPrefix(mode, "fallback_"),
				Rules:   []string{"allow 192.0.2.1"},
			}
		}
		if mode == "allow" {
			return config.AccessConfig{Default: "deny", Rules: []string{"allow 127.0.0.1", "deny 127.0.0.1"}}
		}
		return config.AccessConfig{Default: "deny", Rules: []string{"deny 127.0.0.1", "allow 127.0.0.1"}}
	}
	quotedRules := func(rules []string) string {
		quoted := make([]string, len(rules))
		for i, rule := range rules {
			quoted[i] = fmt.Sprintf("%q", rule)
		}
		return strings.Join(quoted, ", ")
	}
	var data string
	switch format {
	case "toml":
		data = "[defaults]\n"
		block := func(section, mode string) string {
			c := acl(mode)
			return fmt.Sprintf("[%s]\ndefault = %q\nrules = [%s]\n", section, c.Default, quotedRules(c.Rules))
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
			c := acl(mode)
			return fmt.Sprintf("\"access\":{\"default\":%q,\"rules\":[%s]}", c.Default, quotedRules(c.Rules))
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
	// Initialize the real metrics collectors before starting manager goroutines.
	// The metrics listener is isolated on loopback and the fixture process exits at the end.
	metrics.Start(config.MetricsConfig{Enabled: true, Bind: "127.0.0.1:0"})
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
		expected := acl(effective)
		if server.Access == nil || server.Access.Default != expected.Default ||
			!slices.Equal(server.Access.Rules, expected.Rules) {
			t.Fatal("effective ACL differs: wrong inheritance/override")
		}
	}

	// The scheduler publishes the number of discovered backends when it receives
	// backend statistics. Confirm discovery before any denial assertion so that
	// an unavailable route cannot masquerade as ACL enforcement.
	ready := false
	for deadline := time.Now().Add(8 * time.Second); !ready && time.Now().Before(deadline); {
		families, err := prometheus.DefaultGatherer.Gather()
		if err != nil {
			t.Fatal(err)
		}
		for _, family := range families {
			if family.GetName() != "gobetween_server_count" {
				continue
			}
			for _, metric := range family.GetMetric() {
				for _, label := range metric.GetLabel() {
					if label.GetName() == "server" && label.GetValue() == "lab" && metric.GetGauge().GetValue() == 1 {
						ready = true
					}
				}
			}
		}
		if !ready {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if !ready {
		t.Fatal("backend discovery not ready")
	}
	t.Log("backend discovery ready: one backend")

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
	if effective == "deny" || effective == "fallback_deny" {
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
