package access

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/yyyar/gobetween/config"
)

// Decision values are ordered from least to most restrictive.
type Decision uint8

const (
	Allow Decision = iota
	Ask
	Deny
)

type policyRule struct {
	match AccessRule
	decision Decision
}
type policyList struct {
	fallback Decision
	rules []policyRule
	hasAsk bool
	hasMAC bool
}

// Policy is immutable after construction. A missing local list is neutral.
// The global default must be explicit deny.
type Policy struct {
	global policyList
	local *policyList
}

func parseList(cfg *config.AccessConfig, global bool) (policyList, error) {
	var p policyList
	if cfg == nil { return p, errors.New("missing strict access configuration") }
	switch cfg.Default {
	case "deny": p.fallback = Deny
	case "allow":
		if global { return p, errors.New("strict global access requires default deny") }
		p.fallback = Allow
	default: return p, errors.New("strict access default must be allow or deny")
	}
	for _, raw := range cfg.Rules {
		action, addr, ok := strings.Cut(raw, " ")
		if !ok || addr == "" { return p, errors.New("invalid strict access rule") }
		var d Decision
		switch action {
		case "allow": d = Allow
		case "ask": d = Ask; p.hasAsk = true
		case "deny": d = Deny
		default: return p, errors.New("invalid strict access action")
		}
		// Preserve the legacy IP and CIDR matching rules. Only action is new.
		r, err := ParseAccessRule("allow " + addr)
		if err != nil { return p, fmt.Errorf("invalid strict access target: %w", err) }
		if d == Deny && len(r.MAC) != 0 { return p, errors.New("MAC qualifier is not supported on deny rules") }
		if len(r.MAC) != 0 { p.hasMAC = true }
		p.rules = append(p.rules, policyRule{match:*r,decision:d})
	}
	return p,nil
}

// NewPolicy compiles independent global and local ACLs. Explicit UDP ask is
// rejected during config validation; globally matched ask is denied by UDP.
func NewPolicy(global, local *config.AccessConfig, isUDP bool) (*Policy,error) {
	g,err:=parseList(global,true)
	if err!=nil { return nil,err }
	p:=&Policy{global:g}
	if local!=nil {
		l,err:=parseList(local,false)
		if err!=nil { return nil,err }
		if isUDP && l.hasAsk { return nil,errors.New("ask is not supported in UDP local access rules") }
		p.local=&l
	}
	return p,nil
}
func (p policyList) decide(ip *net.IP) Decision {
	for _,r:=range p.rules {
		if r.match.Matches(ip) { return r.decision }
	}
	return p.fallback
}
func (p *Policy) Decide(ip *net.IP) Decision {
	return p.DecideWithMAC(ip, nil)
}

func (p policyList) macMatches(ip *net.IP, lookup MACLookup) bool {
	if !p.hasMAC { return true }
	for _, r := range p.rules {
		if !r.match.macMatches(ip, lookup) {
			return false
		}
	}
	return true
}

// DecideWithMAC intersects the ordinary policy with all effective MAC guards.
// Only TCP supplies a resolver; UDP and unsupported lookups fail closed.
func (p *Policy) DecideWithMAC(ip *net.IP, lookup MACLookup) Decision {
	if p==nil || ip==nil || len(*ip)==0 { return Deny }
	d:=p.global.decide(ip)
	if p.local!=nil {
		l:=p.local.decide(ip)
		if l>d { d=l }
	}
	if d == Deny { return Deny }
	if !p.global.hasMAC && (p.local == nil || !p.local.hasMAC) { return d }
	cached := memoMAC(lookup)
	if !p.global.macMatches(ip, cached) || (p.local != nil && !p.local.macMatches(ip, cached)) {
		return Deny
	}
	return d
}
func (p *Policy) HasAsk() bool {
	return p!=nil && (p.global.hasAsk || (p.local!=nil && p.local.hasAsk))
}

// HasAskRule reports explicit ASK actions without changing legacy ACL parsing.
func HasAskRule(cfg *config.AccessConfig) bool {
	if cfg == nil { return false }
	for _, r := range cfg.Rules {
		if strings.HasPrefix(r, "ask ") { return true }
	}
	return false
}

// NewLegacyPolicy evaluates the one effective inherited/replacing ACL with ASK.
// Legacy empty default means allow; rule ordering and targets are unchanged.
func NewLegacyPolicy(cfg *config.AccessConfig, rejectUDPAsk bool) (*Policy, error) {
	if cfg == nil { return nil, errors.New("missing legacy ASK configuration") }
	local := *cfg
	if local.Default == "" { local.Default = "allow" }
	p, err := parseList(&local, false)
	if err != nil { return nil, err }
	if rejectUDPAsk && p.hasAsk { return nil, errors.New("ask is not supported in UDP local access rules") }
	return &Policy{global: p}, nil
}

// HasMACRule detects new syntax for configuration inheritance and guardrails.
// Invalid extra fields are still subject to the ordinary parser's rejection.
func HasMACRule(cfg *config.AccessConfig) bool {
	if cfg == nil { return false }
	for _, r := range cfg.Rules {
		if len(strings.Fields(r)) > 2 { return true }
	}
	return false
}
