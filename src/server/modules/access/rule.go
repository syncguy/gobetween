package access

/**
 * rule.go - access rule
 *
 * @author Yaroslav Pogrebnyak <yyyaroslav@gmail.com>
 */

import (
	"bytes"
	"errors"
	"net"
	"strings"
)

/**
 * AccessRule defines order (access, deny)
 * and IP or Network
 */
type AccessRule struct {
	Allow     bool
	IsNetwork bool
	Ip        *net.IP
	Network   *net.IPNet
	MAC       net.HardwareAddr // optional Ethernet identity guard, not a credential
}

/**
 * Parses string to AccessRule
 */
func ParseAccessRule(rule string) (*AccessRule, error) {

	parts := strings.Split(rule, " ")
	if len(parts) != 2 && len(parts) != 3 {
		return nil, errors.New("Bad access rule format: " + rule)
	}

	r := parts[0]
	cidrOrIp := parts[1]

	if r != "allow" && r != "deny" {
		return nil, errors.New("Cant parse rule definition " + rule)
	}

	// try check if cidrOrIp is ip and handle

	ipShould := net.ParseIP(cidrOrIp)
	var mac net.HardwareAddr
	if len(parts) == 3 {
		var err error
		mac, err = net.ParseMAC(parts[2])
		if r != "allow" || ipShould == nil || ipShould.To4() == nil || err != nil || len(mac) != 6 || mac[0]&1 != 0 || bytes.Equal(mac, make([]byte, 6)) {
			return nil, errors.New("MAC qualifier requires allow/ask, an exact IPv4 address and a nonzero unicast Ethernet MAC")
		}
	}
	if ipShould != nil {
		return &AccessRule{
			Allow:     r == "allow",
			Ip:        &ipShould,
			IsNetwork: false,
			Network:   nil,
			MAC:       mac,
		}, nil
	}

	_, ipNetShould, _ := net.ParseCIDR(cidrOrIp)
	if ipNetShould != nil {
		return &AccessRule{
			Allow:     r == "allow",
			Ip:        nil,
			IsNetwork: true,
			Network:   ipNetShould,
		}, nil
	}

	return nil, errors.New("Cant parse acces rule target, not an ip or cidr: " + cidrOrIp)

}

/**
 * Checks if ip matches access rule
 */
func (this *AccessRule) Matches(ip *net.IP) bool {

	switch this.IsNetwork {
	case true:
		return this.Network.Contains(*ip)
	case false:
		return (*this.Ip).Equal(*ip)
	}

	return false
}

/**
 * Checks is it's allow or deny rule
 */
func (this *AccessRule) Allows() bool {
	return this.Allow
}

// MACLookup retrieves the operating system's neighbour mapping for the
// actual TCP connection. Nil/unavailable lookup is never an allow.
type MACLookup func() net.HardwareAddr

func memoMAC(lookup MACLookup) MACLookup {
	var mac net.HardwareAddr
	done := false
	return func() net.HardwareAddr {
		if !done {
			done = true
			if lookup != nil {
				mac = lookup()
			}
		}
		return mac
	}
}

// The MAC guard applies to every matching qualified IP in the effective ACL,
// even when an earlier broad IP-only rule would otherwise grant permission.
func (r AccessRule) macMatches(ip *net.IP, lookup MACLookup) bool {
	return len(r.MAC) == 0 || !r.Matches(ip) || bytes.Equal(r.MAC, lookup())
}
