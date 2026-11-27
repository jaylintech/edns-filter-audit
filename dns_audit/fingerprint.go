package main

import (
	"net/netip"
	"strings"
)

type LocalAgent struct {
	Process string `json:"process"`
	Vendor  string `json:"vendor"`
}

type agentSig struct {
	substring string
	vendor    string
}

var knownAgentSignatures = []agentSig{
	{"umbrella", "Cisco Umbrella Roaming Client"},
	{"opendns", "Cisco Umbrella / OpenDNS Client"},
	{"csc_ui", "Cisco Secure Client (Umbrella module)"},
	{"vpnagent", "Cisco Secure Client / AnyConnect"},
	{"dnsfilter", "DNSFilter Roaming Agent"},
	{"cloudflare warp", "Cloudflare WARP / Zero Trust"},
	{"warp-svc", "Cloudflare WARP Service"},
	{"nextdns", "NextDNS Client"},
	{"zscaler", "Zscaler Client Connector"},
	{"zsatray", "Zscaler Client Connector"},
	{"zsaservice", "Zscaler Client Connector"},
	{"forticlient", "Fortinet FortiClient"},
	{"tailscaled", "Tailscale DNS / MagicDNS"},
	{"tailscale-ipn", "Tailscale"},
	{"adguard", "AdGuard"},
	{"scoutdns", "ScoutDNS Roaming Agent"},
	{"defensx", "DefensX"},
	{"dnscrypt", "DNSCrypt Proxy"},
}

func matchKnownAgents(processNames []string) []LocalAgent {
	seen := make(map[string]bool)
	var found []LocalAgent
	for _, proc := range processNames {
		low := strings.ToLower(strings.TrimSpace(proc))
		for _, sig := range knownAgentSignatures {
			if strings.Contains(low, sig.substring) {
				key := low + "|" + sig.vendor
				if !seen[key] {
					seen[key] = true
					found = append(found, LocalAgent{Process: proc, Vendor: sig.vendor})
				}
			}
		}
	}
	return found
}

type vendorCIDRRule struct {
	prefix netip.Prefix
	vendor string
}

var vendorCIDRRules = buildVendorCIDRRules()

func buildVendorCIDRRules() []vendorCIDRRule {
	raw := []struct {
		cidr   string
		vendor string
	}{
		{"75.75.75.0/24", "Comcast Xfinity / Business DNS"},
		{"75.75.76.0/24", "Comcast Xfinity / Business DNS"},
		{"146.112.0.0/16", "Cisco Umbrella / OpenDNS"},
		{"208.67.220.0/22", "Cisco Umbrella / OpenDNS"},
		{"162.158.0.0/15", "Cloudflare / Cloudflare Gateway"},
		{"172.68.0.0/14", "Cloudflare / Cloudflare Gateway"},
		{"104.16.0.0/12", "Cloudflare / Cloudflare Gateway"},
		{"108.162.192.0/18", "Cloudflare / Cloudflare Gateway"},
		{"1.1.1.0/24", "Cloudflare Public DNS"},
		{"1.0.0.0/24", "Cloudflare Public DNS"},
		{"147.72.0.0/16", "Quad9"},
		{"9.9.9.0/24", "Quad9"},
		{"149.112.112.0/24", "Quad9"},
		{"172.217.0.0/16", "Google Public DNS"},
		{"172.253.0.0/16", "Google Public DNS"},
		{"74.125.0.0/16", "Google Public DNS"},
		{"142.250.0.0/15", "Google Public DNS"},
		{"192.178.0.0/15", "Google Public DNS"},
		{"8.8.8.0/24", "Google Public DNS"},
		{"8.8.4.0/24", "Google Public DNS"},
		{"103.247.36.0/23", "DNSFilter"},
		{"45.90.28.0/22", "NextDNS"},
		{"185.228.168.0/23", "CleanBrowsing"},
		{"76.76.2.0/24", "Control D"},
		{"94.140.14.0/23", "AdGuard DNS"},
		// IPv6 Provider Prefixes
		{"2400:cb00::/32", "Cloudflare / Cloudflare Gateway"},
		{"2606:4700::/32", "Cloudflare / Cloudflare Gateway"},
		{"2803:f800::/32", "Cloudflare / Cloudflare Gateway"},
		{"2a06:98c0::/29", "Cloudflare / Cloudflare Gateway"},
		{"2607:f8b0::/32", "Google Public DNS"},
		{"2001:4860::/32", "Google Public DNS"},
		{"2a00:1450::/32", "Google Public DNS"},
		{"2404:6800::/32", "Google Public DNS"},
		{"2620:fe::/48", "Quad9"},
		{"2001:5e8::/32", "Quad9"},
		{"2620:119::/32", "Cisco Umbrella / OpenDNS"},
		{"2620:0:ccc::/48", "Cisco Umbrella / OpenDNS"},
		{"2620:0:ccd::/48", "Cisco Umbrella / OpenDNS"},
		{"2001:558::/32", "Comcast Xfinity / Business DNS"},
		{"2a07:a8c0::/32", "NextDNS"},
		{"2a10:50c0::/32", "AdGuard DNS"},
		{"2606:1a40::/32", "Control D"},
	}
	var out []vendorCIDRRule
	for _, r := range raw {
		if pfx, err := netip.ParsePrefix(r.cidr); err == nil {
			out = append(out, vendorCIDRRule{prefix: pfx, vendor: r.vendor})
		}
	}
	return out
}

func MatchVendorByIP(ipStr string) []string {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var matches []string
	if addr.IsUnspecified() || addr.IsLoopback() {
		return []string{"Local Sinkhole / Loopback"}
	}
	for _, rule := range vendorCIDRRules {
		if rule.prefix.Contains(addr) && !seen[rule.vendor] {
			seen[rule.vendor] = true
			matches = append(matches, rule.vendor)
		}
	}
	return matches
}

func MatchVendorByHostname(hostname string) []string {
	h := strings.ToLower(strings.TrimSuffix(hostname, "."))
	if h == "" {
		return nil
	}
	patterns := []struct {
		substr string
		vendor string
	}{
		{"comcast", "Comcast Business SecurityEdge / Xfinity DNS"},
		{"etp.akamai", "Comcast SecurityEdge / Akamai Enterprise Threat Protector"},
		{"akamaiedge", "Akamai / Comcast SecurityEdge"},
		{"akadns", "Akamai DNS"},
		{"opendns.com", "Cisco Umbrella / OpenDNS"},
		{"umbrella.com", "Cisco Umbrella"},
		{"quad9.net", "Quad9"},
		{"cloudflare", "Cloudflare / Cloudflare Gateway"},
		{"google", "Google Public DNS"},
		{"1e100.net", "Google Public DNS"},
		{"dnsfilter.com", "DNSFilter"},
		{"nextdns.io", "NextDNS"},
		{"cleanbrowsing", "CleanBrowsing"},
		{"controld", "Control D"},
		{"adguard", "AdGuard DNS"},
		{"fortiguard", "Fortinet FortiGuard"},
		{"fortinet", "Fortinet FortiGuard"},
		{"zscaler", "Zscaler"},
		{"forcepoint", "Forcepoint"},
		{"iboss", "iboss"},
		{"securly", "Securly"},
		{"goguardian", "GoGuardian"},
		{"sophos", "Sophos DNS Protection"},
	}
	seen := make(map[string]bool)
	var matches []string
	for _, p := range patterns {
		if strings.Contains(h, p.substr) && !seen[p.vendor] {
			seen[p.vendor] = true
			matches = append(matches, p.vendor)
		}
	}
	return matches
}

func MatchVendorByString(text string) []string {
	return MatchVendorByHostname(text)
}

func IsSinkholeIP(ip string) bool {
	return ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "::" || ip == "::1"
}
