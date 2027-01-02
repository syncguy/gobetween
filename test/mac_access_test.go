package test

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/yyyar/gobetween/config"
	"github.com/yyyar/gobetween/manager"
	"github.com/yyyar/gobetween/metrics"
	"github.com/yyyar/gobetween/server/modules/access"
	"github.com/yyyar/gobetween/server/modules/approval"
	"github.com/yyyar/gobetween/utils/codec"
)

const testMAC = "00:11:22:33:44:55"

func TestMACPolicy(t *testing.T) {
	ip := net.ParseIP("192.0.2.10")
	other := net.ParseIP("192.0.2.20")
	good, _ := net.ParseMAC(testMAC)
	bad, _ := net.ParseMAC("00:11:22:33:44:66")
	acl := func(rules ...string) *config.AccessConfig {
		return &config.AccessConfig{Default: "deny", Rules: rules}
	}
	for _, mode := range []string{"legacy-ip", "legacy-ask", "strict", "strict-local"} {
		for _, tc := range []struct {
			name string
			mac net.HardwareAddr
			matched bool
		}{{"match", good, true}, {"mismatch", bad, false}, {"unavailable", nil, false}} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				calls := 0
				lookup := func() net.HardwareAddr { calls++; return tc.mac }
				action := "allow"
				if mode == "legacy-ask" { action = "ask" }
				binding := action+" 192.0.2.10 "+testMAC
				rules := acl(binding, "allow 192.0.2.0/24")
				if mode != "legacy-ask" {
					// Earlier broad allow must not circumvent the MAC guard.
					rules = acl("allow 192.0.2.0/24", binding)
				}
				if mode == "legacy-ip" {
					a, err := access.NewAccess(rules)
					if err != nil { t.Fatal(err) }
					if got := a.AllowsWithMAC(&ip, lookup); got != tc.matched { t.Fatalf("MAC guard got %v want %v", got, tc.matched) }
					if a.Allows(&ip) { t.Fatal("missing resolver bypassed MAC guard") }
					if !a.AllowsWithMAC(&other, lookup) || calls != 1 { t.Fatal("unqualified IP used resolver") }
					return
				}
				var p *access.Policy
				var err error
				switch mode {
				case "legacy-ask": p, err = access.NewLegacyPolicy(rules, false)
				case "strict": p, err = access.NewPolicy(rules, nil, false)
				case "strict-local": p, err = access.NewPolicy(acl("allow 192.0.2.0/24"), rules, false)
				}
				if err != nil { t.Fatal(err) }
				want := access.Deny
				if tc.matched {
					want = access.Allow
					if mode == "legacy-ask" { want = access.Ask }
				}
				if got := p.DecideWithMAC(&ip, lookup); got != want { t.Fatalf("MAC guard got %v want %v", got, want) }
				if p.Decide(&ip) != access.Deny { t.Fatal("UDP/no resolver bypassed MAC guard") }
				if p.DecideWithMAC(&other, lookup) != access.Allow || calls != 1 { t.Fatal("unqualified IP used resolver") }
			})
		}
	}
	p, err := access.NewPolicy(acl("allow 192.0.2.10 "+testMAC), acl("ask 192.0.2.10 "+testMAC), false)
	if err != nil { t.Fatal(err) }
	calls := 0
	if p.DecideWithMAC(&ip, func() net.HardwareAddr { calls++; return good }) != access.Ask || calls != 1 {
		t.Fatal("global/local bindings must use one lookup and preserve ASK")
	}
	p, err = access.NewPolicy(acl("allow 192.0.2.10 "+testMAC), acl("allow 192.0.2.10 00:11:22:33:44:66"), false)
	if err != nil || p.DecideWithMAC(&ip, func() net.HardwareAddr { return good }) != access.Deny {
		t.Fatal("conflicting global/local binding was allowed", err)
	}
	for _, rule := range []string{
		"allow 192.0.2.0/24 "+testMAC, "allow 2001:db8::1 "+testMAC,
		"allow 192.0.2.10 not-a-mac", "allow 192.0.2.10 00:00:00:00:00:00",
		"allow 192.0.2.10 ff:ff:ff:ff:ff:ff", "allow 192.0.2.10 00:11:22:33:44:55:66:77",
		"deny 192.0.2.10 "+testMAC, "allow 192.0.2.10 "+testMAC+" extra",
	} {
		t.Run("invalid/"+rule, func(t *testing.T) {
			if _, e := access.NewAccess(acl(rule)); e == nil { t.Fatal("legacy accepted invalid MAC rule") }
			if _, e := access.NewPolicy(acl(rule), nil, false); e == nil { t.Fatal("strict accepted invalid MAC rule") }
		})
	}
}

// Real listener/backend/operator tests on loopback. Loopback has no authentic
// Ethernet neighbour: MAC-qualified allow and ask must reject before either
// target is contacted. Positive MAC comparisons are tested separately above;
// a two-machine Ethernet lab is still required to qualify the Win32 lookup.
func TestMACRuntime(t *testing.T) {
	const env = "GOBETWEEN_MAC_FIXTURE"
	if v := os.Getenv(env); v != "" {
		parts := strings.Split(v, ":")
		if len(parts) != 3 { t.Fatal("bad fixture") }
		runMACRuntime(t, parts[0], parts[1], parts[2])
		return
	}
	exe, err := os.Executable()
	if err != nil { t.Fatal(err) }
	for _, mode := range []string{"legacy", "strict"} {
		for _, format := range []string{"toml", "json"} {
			for _, action := range []string{"allow", "ask"} {
				t.Run(mode+"/"+format+"/"+action, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, exe, "-test.run=^TestMACRuntime$", "-test.v")
					cmd.Env = append(os.Environ(), env+"="+mode+":"+format+":"+action)
					out, err := cmd.CombinedOutput()
					if err != nil { t.Fatalf("fixture: %v\n%s", err, out) }
					t.Logf("%s", out)
				})
			}
		}
	}
}

func runMACRuntime(t *testing.T, mode, format, action string) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer backend.Close()
	var hits atomic.Int32
	go func() {
		for {
			c, e := backend.Accept()
			if e != nil { return }
			hits.Add(1)
			c.Write([]byte("unexpected"))
			c.Close()
		}
	}()
	operator, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer operator.Close()
	var key approval.Key
	key[0], key[31] = 19, 71
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(key[:])), 0600); err != nil { t.Fatal(err) }

	reserve := func() string {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil { t.Fatal(e) }
		addr := l.Addr().String()
		l.Close()
		return addr
	}
	bind := reserve()
	rule := action+" 127.0.0.1 "+testMAC
	var data string
	if format == "toml" {
		data = fmt.Sprintf("[defaults]\naccess_mode=%q\n[defaults.access]\ndefault=\"deny\"\nrules=[%q]\n[defaults.approval]\naddress=%q\nsecret_file=%q\ntimeout=\"3s\"\n[servers.lab]\nbind=%q\nprotocol=\"tcp\"\n[servers.lab.discovery]\nkind=\"static\"\nstatic_list=[%q]\n", mode, rule, operator.Addr().String(), keyFile, bind, backend.Addr().String())
	} else {
		data = fmt.Sprintf("{\"defaults\":{\"access_mode\":%q,\"access\":{\"default\":\"deny\",\"rules\":[%q]},\"approval\":{\"address\":%q,\"secret_file\":%q,\"timeout\":\"3s\"}},\"servers\":{\"lab\":{\"bind\":%q,\"protocol\":\"tcp\",\"discovery\":{\"kind\":\"static\",\"static_list\":[%q]}}}}", mode, rule, operator.Addr().String(), keyFile, bind, backend.Addr().String())
	}
	var cfg config.Config
	if err := codec.Decode(data, &cfg, format); err != nil { t.Fatal(err) }
	metrics.Start(config.MetricsConfig{Enabled: true, Bind: "127.0.0.1:0"})
	manager.Initialize(cfg)
	dynamic := cfg.Servers["lab"]
	dynamic.Bind = reserve()
	if err := manager.Create("dynamic", dynamic); err != nil { t.Fatal(err) }
	if mode == "legacy" {
		override := dynamic
		override.Bind = reserve()
		override.Access = &config.AccessConfig{Default:"allow"}
		if err := manager.Create("bypass", override); err == nil {
			t.Fatal("local ACL silently removed global MAC guard")
		}
	}
	ready := map[string]bool{}
	for d := time.Now().Add(8*time.Second); time.Now().Before(d); {
		fs, e := prometheus.DefaultGatherer.Gather()
		if e != nil { t.Fatal(e) }
		for _, f := range fs {
			if f.GetName() != "gobetween_server_count" { continue }
			for _, m := range f.GetMetric() {
				if m.GetGauge().GetValue() != 1 { continue }
				for _, l := range m.GetLabel() {
					if l.GetName() == "server" { ready[l.GetValue()] = true }
				}
			}
		}
		if ready["lab"] && ready["dynamic"] { break }
		time.Sleep(50*time.Millisecond)
	}
	if !ready["lab"] || !ready["dynamic"] { t.Fatal("backend discovery not ready", ready) }
	for _, addr := range []string{bind, dynamic.Bind} {
		c, e := net.DialTimeout("tcp", addr, time.Second)
		if e != nil { t.Fatal(e) }
		c.SetReadDeadline(time.Now().Add(time.Second))
		n, e := c.Read(make([]byte, 1))
		c.Close()
		if n != 0 || e == nil { t.Fatal("MAC denial received data") }
		if ne, ok := e.(net.Error); ok && ne.Timeout() { t.Fatal("MAC denial did not close") }
	}
	if hits.Load() != 0 { t.Fatal("MAC denial reached backend") }
	operator.(*net.TCPListener).SetDeadline(time.Now().Add(150*time.Millisecond))
	if c, e := operator.Accept(); e == nil { c.Close(); t.Fatal("MAC denial reached approval endpoint") } else if ne,ok := e.(net.Error); !ok || !ne.Timeout() { t.Fatal("operator listener error",e) }
	t.Log("MAC guard rejected static and API TCP publications before backend and approval")
}
