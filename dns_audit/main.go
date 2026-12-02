package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	jsonOut := flag.Bool("json", false, "Output structured JSON report to stdout")
	outFile := flag.String("out", "", "Save JSON report to a file path")
	timeoutSec := flag.Float64("timeout", 3.5, "Per-probe network timeout in seconds")
	noPause := flag.Bool("no-pause", false, "Do not wait for Enter when launched from Explorer")
	skipPorts := flag.Bool("skip-ports", false, "Skip outbound port & firewall audit")
	portHost := flag.String("port-host", "", "Custom target host/IP for TCP port checks (default: portquiz.net)")
	portsCSV := flag.String("ports", "", "Comma-separated extra TCP ports to probe (e.g., 691,8080,10443)")
	flag.Parse()

	timeout := time.Duration(*timeoutSec * float64(time.Second))
	if timeout < 500*time.Millisecond {
		timeout = 500 * time.Millisecond
	}

	if !*jsonOut {
		fmt.Println("Running DNS, EDNS0 & Outbound Port Audit (approx. 3-6 seconds)...")
	}

	report := RunAuditWithOptions(AuditOptions{
		Timeout:    timeout,
		SkipPorts:  *skipPorts,
		PortHost:   *portHost,
		ExtraPorts: ParseExtraPorts(*portsCSV),
	})

	if *outFile != "" {
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to marshal JSON: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outFile, raw, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to write %s: %v\n", *outFile, err)
			os.Exit(1)
		}
		if !*jsonOut {
			fmt.Printf("Saved JSON report to %s\n", *outFile)
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "JSON encode error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	printTextReport(report)

	if !*noPause && ShouldPauseOnExit() {
		fmt.Print("\nPress Enter to exit...")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
}

func printSection(title string) {
	fmt.Println()
	fmt.Println("==============================================================================")
	fmt.Printf(" %s\n", title)
	fmt.Println("==============================================================================")
}

func printTextReport(r *AuditReport) {
	printSection("VERDICT SUMMARY")
	fmt.Printf("  Interception Status : %s\n", r.Verdict.InterceptionStatus)
	fmt.Printf("  Interceptor Location: %s\n", valueOrDash(r.Verdict.InterceptorLocation))
	fmt.Printf("  Likely Filter Engine: %s\n", valueOrDash(r.Verdict.LikelyFilterEngine))
	fmt.Printf("  EDNS Roaming Status : %s\n", r.Verdict.EDNSRoamingStatus)
	if r.Verdict.PortAuditSummary != "" {
		fmt.Printf("  Port Audit Summary  : %s\n", r.Verdict.PortAuditSummary)
	}
	if len(r.Verdict.UpstreamResolvers) > 0 {
		fmt.Printf("  Upstream Resolvers  : %s\n", strings.Join(r.Verdict.UpstreamResolvers, ", "))
	}
	fmt.Printf("  Audit Duration      : %d ms\n", r.DurationMs)

	fmt.Println("\n  Proxy Localization Metrics:")
	fmt.Printf("    - Cached UDP/53 8.8.8.8 RTT : %d ms (TTL=%d) | 1.1.1.1 RTT : %d ms (TTL=%d)\n",
		r.ProxyFingerprint.CachedUDP88Ms, r.ProxyFingerprint.TTL88,
		r.ProxyFingerprint.CachedUDP11Ms, r.ProxyFingerprint.TTL11)
	fmt.Printf("    - Min WAN DoH/DoT RTT       : %d ms | Shared Cache=%v | Multi-Upstream=%v\n",
		r.ProxyFingerprint.MinWanEncryptedMs, r.ProxyFingerprint.SharedCacheDetected, r.ProxyFingerprint.MultiUpstreamForwarder)
	if r.ProxyFingerprint.BlockSignature != "" {
		fmt.Printf("    - Block Sinkhole Signature  : %s\n", r.ProxyFingerprint.BlockSignature)
	}
	if r.ProxyFingerprint.VersionBind != "" {
		fmt.Printf("    - CHAOS version.bind        : %s\n", r.ProxyFingerprint.VersionBind)
	}

	fmt.Println("\n  Suspected Providers / Signals:")
	if len(r.Verdict.SuspectedProviders) == 0 {
		fmt.Println("    - None identified")
	} else {
		for _, sp := range r.Verdict.SuspectedProviders {
			fmt.Printf("    * %s\n", sp.Vendor)
			for _, ev := range sp.Evidence {
				fmt.Printf("        - %s\n", ev)
			}
		}
	}

	fmt.Println("\n  Active Controls / Filtering Summary:")
	for _, line := range r.Verdict.FilteringSummary {
		fmt.Printf("    - %s\n", line)
	}

	printSection("1. LOCAL HOST & SYSTEM DNS")
	fmt.Printf("  Hostname            : %s\n", r.Host.Hostname)
	fmt.Printf("  Outbound Local IP   : %s\n", valueOrDash(r.Host.OutboundLocalIP))
	fmt.Printf("  Configured DNS      : %s\n", strings.Join(r.Host.ConfiguredDNS, ", "))
	fmt.Printf("  Loopback 127.0.0.1  : %v\n", r.Host.LoopbackDNSActive)
	if len(r.Host.LocalAgents) == 0 {
		fmt.Println("  Local DNS Agents    : None detected in running processes")
	} else {
		fmt.Println("  Local DNS Agents    :")
		for _, ag := range r.Host.LocalAgents {
			fmt.Printf("    - %s (%s)\n", ag.Process, ag.Vendor)
		}
	}

	printSection("2. RESOLVER EGRESS & PUBLIC IP REFLECTION")
	for _, p := range r.EgressProbes {
		if p.Error != "" {
			fmt.Printf("  - %-24s [%-6s] ERROR: %s\n", p.Target, p.Transport, p.Error)
			continue
		}
		fmt.Printf("  - %-24s [%-6s] (%3d ms) Egress=%-16s Public/ECS=%s\n",
			p.Target, p.Transport, p.LatencyMs, valueOrDash(p.EgressIP), combineNonEmpty(p.PublicIP, p.ECSSubnet))
	}
	if len(r.EgressIPs) > 0 {
		fmt.Println("\n  Unique Egress IP Attribution (via DoH Reverse PTR + CIDR):")
		for _, info := range r.EgressIPs {
			vend := "Unclassified"
			if len(info.Vendors) > 0 {
				vend = strings.Join(info.Vendors, "; ")
			}
			fmt.Printf("    * %-16s PTR=%-36s [%s]\n", info.IP, valueOrDash(info.PTR), vend)
		}
	}

	printSection("3. EDNS0 SURVIVAL (NSID / COOKIE / GEO-ECS / EDE)")
	fmt.Println("  NSID (Option 3 - UDP/53 vs DoH):")
	for _, n := range r.EDNSChecks.NSIDs {
		val := "<none>"
		if n.Error != "" {
			val = "ERR: " + n.Error
		} else if n.NSID != "" {
			val = fmt.Sprintf("%q (hex=%s)", n.NSID, n.Hex)
		}
		fmt.Printf("    - %-24s [%-6s] %s\n", n.Target, n.Transport, val)
	}

	fmt.Println("\n  DNS Cookies (Option 10):")
	for _, c := range r.EDNSChecks.Cookies {
		status := "<none>"
		if c.Error != "" {
			status = "ERR: " + c.Error
		} else if c.HasServer {
			status = "Supported (" + c.ServerCookie + ")"
		}
		fmt.Printf("    - %-24s %s\n", c.Target, status)
	}

	fmt.Println("\n  Geo-ECS Reflection (Option 8 via 8.8.8.8):")
	for _, g := range r.EDNSChecks.GeoECS {
		if g.Error != "" {
			fmt.Printf("    - %-4s (%s) ERR: %s\n", g.Region, g.SentECS, g.Error)
			continue
		}
		fmt.Printf("    - %-4s (%-14s) myaddr=%v | www.google.com=%v\n", g.Region, g.SentECS, g.MyAddrTXT, g.GoogleA)
	}

	fmt.Println("\n  Live RFC 8914 Extended DNS Errors (dnssec-failed.org, DO=1):")
	for _, e := range r.EDNSChecks.EDEs {
		if e.Error != "" {
			fmt.Printf("    - %-24s ERR: %s\n", e.Target, e.Error)
			continue
		}
		edeStr := "<none>"
		if len(e.EDEs) > 0 {
			var parts []string
			for _, item := range e.EDEs {
				parts = append(parts, fmt.Sprintf("Code %d (%s): %q", item.Code, item.Name, item.Text))
			}
			edeStr = strings.Join(parts, "; ")
		}
		fmt.Printf("    - %-24s RCODE=%-8s EDE=%s\n", e.Target, e.RCode, edeStr)
	}

	printSection("4. CONTENT FILTERING, SAFESEARCH & CANARIES")
	for _, fc := range r.FilterChecks {
		sysS := formatObs(fc.SystemDNS)
		udpS := formatObs(fc.PublicUDP88)
		dohS := formatObs(fc.DoHBaseline)
		fmt.Printf("  - %-24s (%s)\n", fc.CheckName, fc.Domain)
		fmt.Printf("      System=%-18s | UDP/8.8.8.8=%-18s | DoH=%-18s\n", sysS, udpS, dohS)
		fmt.Printf("      Result: %s\n", fc.Summary)
	}

	printSection("5. ENCRYPTED DNS & TCP/53 REACHABILITY")
	for _, rc := range r.Reachability {
		status := "REACHABLE"
		detail := fmt.Sprintf("%d ms", rc.LatencyMs)
		if !rc.Reachable {
			status = "BLOCKED/ERR"
			detail = rc.Error
		}
		fmt.Printf("  - %-20s [%-6s] %-12s (%s)\n", rc.Name, rc.Protocol, status, detail)
	}

	if r.PortAudit != nil {
		printSection("6. OUTBOUND PORT & FIREWALL AUDIT (PC vs. ROUTER/ISP)")
		fmt.Printf("  TCP Probe Target    : %s", r.PortAudit.TargetHost)
		if r.PortAudit.TargetIP != "" {
			fmt.Printf(" (%s)", r.PortAudit.TargetIP)
		}
		fmt.Println()
		if r.PortAudit.LocalFirewall.Available {
			var profs []string
			for _, p := range r.PortAudit.LocalFirewall.Profiles {
				state := "Off"
				if p.Enabled {
					state = "On"
				}
				profs = append(profs, fmt.Sprintf("%s=%s(Out:%s)", p.Name, state, p.DefaultOutboundAction))
			}
			fmt.Printf("  PC Firewall Profiles: %s (Outbound Block Rules: %d)\n",
				strings.Join(profs, ", "), len(r.PortAudit.LocalFirewall.BlockRules))
		} else {
			fmt.Println("  PC Firewall Profiles: Not available on this OS")
		}
		fmt.Println()
		for _, pr := range r.PortAudit.Results {
			if pr.Status == "OPEN" {
				fmt.Printf("  - %-3s/%-5d %-22s -> OPEN (%d ms)\n", pr.Protocol, pr.Port, pr.Service, pr.LatencyMs)
			} else {
				extra := pr.Error
				if pr.MatchedRule != "" {
					extra = "Rule: " + pr.MatchedRule
				}
				fmt.Printf("  - %-3s/%-5d %-22s -> BLOCKED [%s] (%s)\n", pr.Protocol, pr.Port, pr.Service, pr.Blocker, extra)
			}
		}
		if len(r.PortAudit.LocalUDPWarnings) > 0 {
			fmt.Println("\n  Local VPN UDP Firewall Warnings:")
			for _, w := range r.PortAudit.LocalUDPWarnings {
				fmt.Printf("    ! %s\n", w)
			}
		}
	}
	fmt.Println()
}

func formatObs(o *FilterProbeObservation) string {
	if o == nil {
		return "N/A"
	}
	if o.Error != "" {
		return "ERR"
	}
	if len(o.IPs) > 0 {
		return fmt.Sprintf("%s (%s)", o.Status, o.IPs[0])
	}
	return fmt.Sprintf("%s (%s)", o.Status, o.RCode)
}

func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func combineNonEmpty(a, b string) string {
	if a != "" && b != "" {
		return a + " / ECS " + b
	}
	if a != "" {
		return a
	}
	if b != "" {
		return "ECS " + b
	}
	return "-"
}
