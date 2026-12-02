package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type FirewallProfileInfo struct {
	Name                  string `json:"name"`
	Enabled               bool   `json:"enabled"`
	DefaultOutboundAction string `json:"default_outbound_action"` // Allow, Block, Unknown
}

type FirewallBlockRule struct {
	Name        string   `json:"name"`
	Protocol    string   `json:"protocol"` // TCP, UDP, Any
	RemotePorts []string `json:"remote_ports,omitempty"`
	App         string   `json:"app,omitempty"`
	LocalUser   string   `json:"local_user,omitempty"`
	RemoteAddr  string   `json:"remote_addr,omitempty"`
	Service     string   `json:"service,omitempty"`
}

type LocalFirewallInfo struct {
	Available  bool                  `json:"available"`
	Profiles   []FirewallProfileInfo `json:"profiles,omitempty"`
	BlockRules []FirewallBlockRule   `json:"block_rules,omitempty"`
	Error      string                `json:"error,omitempty"`
}

type PortProbeSpec struct {
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"` // TCP, UDP
	Service     string `json:"service"`
	TargetHost  string `json:"target_host,omitempty"`
	ProbeMethod string `json:"probe_method"` // tcp_connect, ntp, stun
}

type PortCheckResult struct {
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	Service     string `json:"service"`
	Target      string `json:"target"`
	Status      string `json:"status"`  // OPEN, BLOCKED
	Blocker     string `json:"blocker"` // NONE, PC_FIREWALL, ROUTER_OR_ISP (timeout/drop), ROUTER_OR_ISP (active reject), TARGET_UNREACHABLE
	MatchedRule string `json:"matched_rule,omitempty"`
	LatencyMs   int64  `json:"latency_ms"`
	Error       string `json:"error,omitempty"`
}

type PortAuditOptions struct {
	Timeout    time.Duration
	PortHost   string
	ExtraPorts []int
	DoHReach   bool
}

type PortAuditReport struct {
	TargetHost       string            `json:"target_host"`
	TargetIP         string            `json:"target_ip,omitempty"`
	LocalFirewall    LocalFirewallInfo `json:"local_firewall"`
	Results          []PortCheckResult `json:"results"`
	LocalUDPWarnings []string          `json:"local_udp_warnings,omitempty"`
	Summary          string            `json:"summary"`
}

func DefaultPortSpecs(targetHost string, extraPorts []int) []PortProbeSpec {
	host := strings.TrimSpace(targetHost)
	if host == "" {
		host = "portquiz.net"
	}
	specs := []PortProbeSpec{
		{Port: 691, Protocol: "TCP", Service: "Barracuda VPN (TINA)", TargetHost: host, ProbeMethod: "tcp_connect"},
		{Port: 80, Protocol: "TCP", Service: "HTTP Web", TargetHost: host, ProbeMethod: "tcp_connect"},
		{Port: 443, Protocol: "TCP", Service: "HTTPS / SSL VPN", TargetHost: host, ProbeMethod: "tcp_connect"},
		{Port: 587, Protocol: "TCP", Service: "SMTP Submission", TargetHost: host, ProbeMethod: "tcp_connect"},
		{Port: 853, Protocol: "TCP", Service: "DNS-over-TLS (DoT)", TargetHost: host, ProbeMethod: "tcp_connect"},
		{Port: 993, Protocol: "TCP", Service: "IMAPS Secure Mail", TargetHost: host, ProbeMethod: "tcp_connect"},
		{Port: 1194, Protocol: "TCP", Service: "OpenVPN (TCP)", TargetHost: host, ProbeMethod: "tcp_connect"},
		{Port: 1723, Protocol: "TCP", Service: "PPTP VPN", TargetHost: host, ProbeMethod: "tcp_connect"},
		{Port: 3389, Protocol: "TCP", Service: "RDP Remote Desktop", TargetHost: host, ProbeMethod: "tcp_connect"},
		{Port: 4500, Protocol: "TCP", Service: "IPsec NAT-T Check", TargetHost: host, ProbeMethod: "tcp_connect"},
		{Port: 8443, Protocol: "TCP", Service: "Alt HTTPS / SSL VPN", TargetHost: host, ProbeMethod: "tcp_connect"},
		{Port: 123, Protocol: "UDP", Service: "NTP Time Sync", TargetHost: "time.cloudflare.com", ProbeMethod: "ntp"},
		{Port: 3478, Protocol: "UDP", Service: "STUN / VoIP / Teams", TargetHost: "stun.cloudflare.com", ProbeMethod: "stun"},
	}

	seen := make(map[int]bool)
	for _, s := range specs {
		if s.Protocol == "TCP" {
			seen[s.Port] = true
		}
	}
	for _, p := range extraPorts {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			specs = append(specs, PortProbeSpec{
				Port:        p,
				Protocol:    "TCP",
				Service:     fmt.Sprintf("Custom TCP/%d", p),
				TargetHost:  host,
				ProbeMethod: "tcp_connect",
			})
		}
	}
	return specs
}

func ParseExtraPorts(csv string) []int {
	if strings.TrimSpace(csv) == "" {
		return nil
	}
	seen := make(map[int]bool)
	var out []int
	for _, part := range strings.Split(csv, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(part))
		if err == nil && p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// parseWindowsFirewallRule parses a Windows registry FirewallRules string and
// returns it only when it is an active outbound Block rule.
func parseWindowsFirewallRule(ruleID, raw string) (FirewallBlockRule, bool) {
	var action, active, dir, protoRaw, name, app, luAuth, svc string
	var rports, raddrs []string
	for _, field := range strings.Split(raw, "|") {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch k {
		case "Action":
			action = v
		case "Active":
			active = v
		case "Dir":
			dir = v
		case "Protocol":
			protoRaw = v
		case "RPort":
			rports = append(rports, v)
		case "RA4", "RA6":
			raddrs = append(raddrs, v)
		case "Name":
			name = v
		case "App":
			app = v
		case "LUAuth":
			luAuth = v
		case "Svc":
			svc = v
		}
	}
	if !strings.EqualFold(action, "Block") || !strings.EqualFold(active, "TRUE") || !strings.EqualFold(dir, "Out") {
		return FirewallBlockRule{}, false
	}
	// Skip user-SID-scoped or service-scoped rules (e.g., isolated sandbox rules) that don't apply host-wide
	if luAuth != "" || svc != "" {
		return FirewallBlockRule{}, false
	}
	proto := "Any"
	switch protoRaw {
	case "6":
		proto = "TCP"
	case "17":
		proto = "UDP"
	case "", "256":
		proto = "Any"
	default:
		proto = protoRaw
	}
	if name == "" {
		name = ruleID
	}
	if len(rports) == 0 {
		rports = []string{"*"}
	}
	return FirewallBlockRule{
		Name:        name,
		Protocol:    proto,
		RemotePorts: rports,
		App:         app,
		LocalUser:   luAuth,
		RemoteAddr:  strings.Join(raddrs, ","),
		Service:     svc,
	}, true
}

func ruleMatchesPort(rule FirewallBlockRule, proto string, port int, currentExeBase string) bool {
	if rule.Protocol != "Any" && !strings.EqualFold(rule.Protocol, proto) {
		return false
	}
	if rule.App != "" {
		ruleBase := filepath.Base(strings.ReplaceAll(rule.App, "\\", string(os.PathSeparator)))
		if currentExeBase == "" || !strings.EqualFold(ruleBase, currentExeBase) {
			return false
		}
	}
	for _, rp := range rule.RemotePorts {
		clean := strings.TrimSpace(rp)
		if clean == "" || clean == "*" || strings.EqualFold(clean, "Any") {
			return true
		}
		if loStr, hiStr, isRange := strings.Cut(clean, "-"); isRange {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 == nil && err2 == nil && port >= lo && port <= hi {
				return true
			}
			continue
		}
		if p, err := strconv.Atoi(clean); err == nil && p == port {
			return true
		}
	}
	return false
}

func findMatchingPCBlockRule(fw LocalFirewallInfo, proto string, port int, currentExeBase string) string {
	for _, rule := range fw.BlockRules {
		if ruleMatchesPort(rule, proto, port, currentExeBase) {
			return rule.Name
		}
	}
	return ""
}

func hasDefaultOutboundBlock(fw LocalFirewallInfo) bool {
	for _, p := range fw.Profiles {
		if p.Enabled && strings.EqualFold(p.DefaultOutboundAction, "Block") {
			return true
		}
	}
	return false
}

func classifyPortFailure(err error, errno int, fw LocalFirewallInfo, proto string, port int, currentExeBase string) (blocker string, matchedRule string) {
	matched := findMatchingPCBlockRule(fw, proto, port, currentExeBase)
	errLow := ""
	if err != nil {
		errLow = strings.ToLower(err.Error())
	}
	if errno == 10013 || strings.Contains(errLow, "access permissions") || strings.Contains(errLow, "access is denied") {
		if matched == "" {
			matched = "Local socket blocked by OS firewall/security policy (WSAEACCES 10013)"
		}
		return "PC_FIREWALL", matched
	}
	if matched != "" {
		return "PC_FIREWALL", matched
	}
	if hasDefaultOutboundBlock(fw) {
		return "PC_FIREWALL", "Windows Firewall DefaultOutboundAction=Block"
	}
	if errno == 10061 || errno == 10051 || errno == 10065 ||
		strings.Contains(errLow, "connection refused") ||
		strings.Contains(errLow, "network is unreachable") ||
		strings.Contains(errLow, "host is unreachable") {
		return "ROUTER_OR_ISP (active reject)", ""
	}
	return "ROUTER_OR_ISP (timeout/drop)", ""
}

func extractErrno(err error) int {
	var se syscall.Errno
	if errors.As(err, &se) {
		return int(se)
	}
	return 0
}

func resolveHostViaDoH(host string, timeout time.Duration) string {
	if net.ParseIP(host) != nil {
		return host
	}
	if msg, err := BuildQuery(host, QTypeA, false); err == nil {
		if resp, _, err := SendDoH(msg, "https://cloudflare-dns.com/dns-query", timeout); err == nil && resp != nil {
			for _, rr := range resp.Answers {
				if ip := DecodeIPString(rr); ip != "" {
					return ip
				}
			}
		}
	}
	if ips, err := net.LookupHost(host); err == nil {
		for _, ip := range ips {
			if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
				return ip
			}
		}
		if len(ips) > 0 {
			return ips[0]
		}
	}
	return ""
}

func RunPortAudit(opts PortAuditOptions) PortAuditReport {
	targetHost := strings.TrimSpace(opts.PortHost)
	if targetHost == "" {
		targetHost = "portquiz.net"
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	probeTimeout := timeout
	if probeTimeout > 2500*time.Millisecond {
		probeTimeout = 2500 * time.Millisecond
	}

	fw := GetLocalFirewallInfo()
	exeBase := ""
	if exe, err := os.Executable(); err == nil {
		exeBase = filepath.Base(exe)
	}

	specs := DefaultPortSpecs(targetHost, opts.ExtraPorts)
	targetIP := resolveHostViaDoH(targetHost, probeTimeout)

	// Cache resolved IPs for UDP endpoints (time.cloudflare.com, stun.cloudflare.com)
	resolvedCache := map[string]string{}
	if targetIP != "" {
		resolvedCache[targetHost] = targetIP
	}
	for _, s := range specs {
		if _, ok := resolvedCache[s.TargetHost]; !ok {
			if ip := resolveHostViaDoH(s.TargetHost, probeTimeout); ip != "" {
				resolvedCache[s.TargetHost] = ip
			}
		}
	}

	results := make([]PortCheckResult, len(specs))
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup

	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, spec PortProbeSpec) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			destIP := resolvedCache[spec.TargetHost]
			dest := spec.TargetHost
			if destIP != "" {
				dest = destIP
			}
			res := PortCheckResult{
				Port:     spec.Port,
				Protocol: spec.Protocol,
				Service:  spec.Service,
				Target:   net.JoinHostPort(spec.TargetHost, strconv.Itoa(spec.Port)),
			}

			var dur time.Duration
			var err error
			switch spec.ProbeMethod {
			case "tcp_connect":
				dur, err = probeTCPPort(dest, spec.Port, probeTimeout)
			case "ntp":
				dur, err = probeUDPPortNTP(dest, spec.Port, probeTimeout)
			case "stun":
				dur, err = probeUDPPortSTUN(dest, spec.Port, probeTimeout)
			}
			res.LatencyMs = dur.Milliseconds()
			if err == nil {
				res.Status = "OPEN"
				res.Blocker = "NONE"
			} else {
				res.Status = "BLOCKED"
				res.Error = err.Error()
				blocker, rule := classifyPortFailure(err, extractErrno(err), fw, spec.Protocol, spec.Port, exeBase)
				res.Blocker = blocker
				res.MatchedRule = rule
			}
			results[idx] = res
		}(i, sp)
	}
	wg.Wait()

	// Avoid false-positive router-block attribution when default portquiz.net itself is down/unreachable
	if opts.PortHost == "" && opts.DoHReach {
		var p80Blocked, p443Blocked bool
		for _, r := range results {
			if r.Protocol == "TCP" && r.Port == 80 && r.Status == "BLOCKED" && r.Blocker != "PC_FIREWALL" {
				p80Blocked = true
			}
			if r.Protocol == "TCP" && r.Port == 443 && r.Status == "BLOCKED" && r.Blocker != "PC_FIREWALL" {
				p443Blocked = true
			}
		}
		if p80Blocked && p443Blocked {
			for i := range results {
				if results[i].Protocol == "TCP" && results[i].Status == "BLOCKED" && results[i].Blocker != "PC_FIREWALL" {
					results[i].Blocker = "TARGET_UNREACHABLE"
				}
			}
		}
	}

	// Check local firewall rules for key VPN UDP ports even without public UDP echo responders
	var udpWarnings []string
	vpnUDPPorts := []struct {
		port int
		desc string
	}{
		{691, "Barracuda VPN UDP/691"},
		{500, "IKEv2/IPsec UDP/500"},
		{4500, "IPsec NAT-T UDP/4500"},
		{1194, "OpenVPN UDP/1194"},
		{51820, "WireGuard UDP/51820"},
	}
	for _, vp := range vpnUDPPorts {
		if rule := findMatchingPCBlockRule(fw, "UDP", vp.port, exeBase); rule != "" {
			udpWarnings = append(udpWarnings, fmt.Sprintf("%s matched local Windows Firewall block rule %q", vp.desc, rule))
		}
	}
	if hasDefaultOutboundBlock(fw) {
		udpWarnings = append(udpWarnings, "Windows Firewall has DefaultOutboundAction=Block on an active profile")
	}

	summary := buildPortAuditSummary(results, udpWarnings)
	return PortAuditReport{
		TargetHost:       targetHost,
		TargetIP:         targetIP,
		LocalFirewall:    fw,
		Results:          results,
		LocalUDPWarnings: udpWarnings,
		Summary:          summary,
	}
}

func buildPortAuditSummary(results []PortCheckResult, udpWarnings []string) string {
	var pcBlocked, routerBlocked, targetDown []string
	openCount := 0
	tcp691Open := false
	for _, r := range results {
		tag := fmt.Sprintf("%s/%d", r.Protocol, r.Port)
		if r.Status == "OPEN" {
			openCount++
			if r.Protocol == "TCP" && r.Port == 691 {
				tcp691Open = true
			}
			continue
		}
		if r.Blocker == "PC_FIREWALL" {
			pcBlocked = append(pcBlocked, tag)
		} else if r.Blocker == "TARGET_UNREACHABLE" {
			targetDown = append(targetDown, tag)
		} else {
			routerBlocked = append(routerBlocked, tag)
		}
	}

	if len(pcBlocked) == 0 && len(routerBlocked) == 0 && len(targetDown) == 0 && len(udpWarnings) == 0 {
		if tcp691Open {
			return fmt.Sprintf("All %d tested ports OPEN (including Barracuda VPN TCP/691)", openCount)
		}
		return fmt.Sprintf("All %d tested ports OPEN", openCount)
	}

	var parts []string
	if len(pcBlocked) > 0 {
		parts = append(parts, "Blocked by PC Firewall: "+strings.Join(pcBlocked, ", "))
	}
	if len(routerBlocked) > 0 {
		parts = append(parts, "Blocked by Router/ISP: "+strings.Join(routerBlocked, ", "))
	}
	if len(targetDown) > 0 {
		parts = append(parts, "Target unreachable (DoH up): "+strings.Join(targetDown, ", "))
	}
	if len(udpWarnings) > 0 {
		parts = append(parts, fmt.Sprintf("%d local VPN UDP firewall warning(s)", len(udpWarnings)))
	}
	return strings.Join(parts, " | ")
}

func probeTCPPort(ipOrHost string, port int, timeout time.Duration) (time.Duration, error) {
	target := net.JoinHostPort(ipOrHost, strconv.Itoa(port))
	var lastErr error
	var totalElapsed time.Duration
	for attempt := 0; attempt < 2; attempt++ {
		start := time.Now()
		conn, err := net.DialTimeout("tcp", target, timeout)
		elapsed := time.Since(start)
		totalElapsed = elapsed
		if err == nil {
			_ = conn.Close()
			return elapsed, nil
		}
		lastErr = err
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			return elapsed, err
		}
	}
	return totalElapsed, lastErr
}

func probeUDPPortNTP(ipOrHost string, port int, timeout time.Duration) (time.Duration, error) {
	pkt := make([]byte, 48)
	pkt[0] = 0x1B // LI=0, VN=3, Mode=3 (client)
	return probeUDPRoundTrip(ipOrHost, port, pkt, 12, timeout)
}

func probeUDPPortSTUN(ipOrHost string, port int, timeout time.Duration) (time.Duration, error) {
	pkt := make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], 0x0001)     // Binding Request
	binary.BigEndian.PutUint16(pkt[2:4], 0x0000)     // Message Length
	binary.BigEndian.PutUint32(pkt[4:8], 0x2112A442) // Magic Cookie
	_, _ = rand.Read(pkt[8:20])                      // Transaction ID
	return probeUDPRoundTrip(ipOrHost, port, pkt, 20, timeout)
}

func probeUDPRoundTrip(ipOrHost string, port int, payload []byte, minResp int, timeout time.Duration) (time.Duration, error) {
	target := net.JoinHostPort(ipOrHost, strconv.Itoa(port))
	start := time.Now()
	conn, err := net.DialTimeout("udp", target, timeout)
	if err != nil {
		return time.Since(start), err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(payload); err != nil {
		return time.Since(start), err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	elapsed := time.Since(start)
	if err != nil {
		return elapsed, err
	}
	if n < minResp {
		return elapsed, fmt.Errorf("short UDP response (%d bytes)", n)
	}
	return elapsed, nil
}
