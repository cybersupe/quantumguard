package find

import (
	"fmt"
	"net/netip"
)

// Scope is what the person who installed the collector allows, in the local file. The service cannot widen it.
type Scope struct{ Allow, Deny []netip.Prefix }

var never = []netip.Prefix{ // this computer itself, link-local (cloud credentials live at 169.254.169.254) and multicast
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"), netip.MustParsePrefix("fd00:ec2::254/128"), netip.MustParsePrefix("100.100.100.200/32")}

func Prefixes(list []string) ([]netip.Prefix, error) {
	out := []netip.Prefix{}
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("%q is not a network such as 10.1.2.0/24", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("%q: write it as an IPv4 network", s)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// private: RFC 1918, RFC 6598 and unique local IPv6. The collector is for inside a network. Public addresses are not
// scanned, because owning a network cannot be proved from here.
func private(a netip.Addr) bool {
	return a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

func (s *Scope) Allows(a netip.Addr) bool {
	if a.Is4In6() || a.Zone() != "" || !private(a) {
		return false
	}
	for _, list := range [][]netip.Prefix{never, s.Deny} {
		for _, p := range list {
			if p.Contains(a) {
				return false
			}
		}
	}
	for _, p := range s.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
