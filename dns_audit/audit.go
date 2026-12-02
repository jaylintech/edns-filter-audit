package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type AuditOptions struct {
	Timeout    time.Duration
	SkipPorts  bool
	PortHost   string
	ExtraPorts []int
}

type AuditReport struct {
	Timestamp        string              `json:"timestamp"`
	Host             HostInfo            `json:"host"`
	EgressProbes     []EgressProbeResult `json:"egress_probes"`
	EgressIPs        []EgressIPInfo      `json:"egress_ips"`
	EDNSChecks       EDNSProbeSuite      `json:"edns_checks"`
	ProxyFingerprint ProxyFingerprint    `json:"proxy_fingerprint"`
	FilterChecks     []FilterCheckResult `json:"filter_checks"`
	Reachability     []ReachabilityCheck `json:"reachability"`
	PortAudit        *PortAuditReport    `json:"port_audit,omitempty"`
	Verdict          AuditVerdict        `json:"verdict"`
	DurationMs       int64               `json:"duration_ms"`
}

type ProxyFingerprint struct {
	CachedUDP88Ms          int64  `json:"cached_udp_8888_ms"`
	TTL88                  int64  `json:"ttl_8888"`
	CachedUDP11Ms          int64  `json:"cached_udp_1111_ms"`
	TTL11                  int64  `json:"ttl_1111"`
	SharedCacheDetected    bool   `json:"shared_cache_detected"`
	MinWanEncryptedMs      int64  `json:"min_wan_encrypted_ms"`
	MultiUpstreamForwarder bool   `json:"multi_upstream_forwarder"`
	VersionBind            string `json:"version_bind,omitempty"`
	BlockSignature         string `json:"block_signature,omitempty"`
	LocationHint           string `json:"location_hint"`
}

type HostInfo struct {
	Hostname          string       `json:"hostname"`
	OutboundLocalIP   string       `json:"outbound_local_ip"`
	ConfiguredDNS     []string     `json:"configured_dns"`
	LoopbackDNSActive bool         `json:"loopback_dns_active"`
	LocalAgents       []LocalAgent `json:"local_agents"`
}

type EgressProbeResult struct {
	Target          string   `json:"target"`
	Transport       string   `json:"transport"`
	AkamaiTXT       []string `json:"akamai_txt,omitempty"`
	GoogleAddrTXT   []string `json:"google_addr_txt,omitempty"`
	OpenDNSMyIP     string   `json:"opendns_myip,omitempty"`
	OpenDNSDebugTXT []string `json:"opendns_debug_txt,omitempty"`
	EgressIP        string   `json:"egress_ip,omitempty"`
	PublicIP        string   `json:"public_ip,omitempty"`
	ECSSubnet       string   `json:"ecs_subnet,omitempty"`
	LatencyMs       int64    `json:"latency_ms"`
	Error           string   `json:"error,omitempty"`
}

type EgressIPInfo struct {
	IP      string   `json:"ip"`
	PTR     string   `json:"ptr,omitempty"`
	Vendors []string `json:"vendors,omitempty"`
}

type NSIDResult struct {
	Target    string `json:"target"`
	Transport string `json:"transport"`
	NSID      string `json:"nsid,omitempty"`
	Hex       string `json:"hex,omitempty"`
	LatencyMs int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

type CookieResult struct {
	Target       string `json:"target"`
	HasServer    bool   `json:"has_server_cookie"`
	ServerCookie string `json:"server_cookie,omitempty"`
	LatencyMs    int64  `json:"latency_ms"`
	Error        string `json:"error,omitempty"`
}

type GeoECSResult struct {
	Region    string   `json:"region"`
	SentECS   string   `json:"sent_ecs"`
	MyAddrTXT []string `json:"myaddr_txt,omitempty"`
	GoogleA   []string `json:"google_a,omitempty"`
	Error     string   `json:"error,omitempty"`
}

type EDEResult struct {
	Target string    `json:"target"`
	RCode  string    `json:"rcode"`
	EDEs   []EDEInfo `json:"edes,omitempty"`
	Error  string    `json:"error,omitempty"`
}

type EDNSProbeSuite struct {
	NSIDs   []NSIDResult   `json:"nsids"`
	Cookies []CookieResult `json:"cookies"`
	GeoECS  []GeoECSResult `json:"geo_ecs"`
	EDEs    []EDEResult    `json:"edes"`
}

type FilterProbeObservation struct {
	RCode   string    `json:"rcode"`
	IPs     []string  `json:"ips,omitempty"`
	CNAMEs  []string  `json:"cnames,omitempty"`
	MinTTL  int64     `json:"min_ttl"`
	EDEs    []EDEInfo `json:"edes,omitempty"`
	Vendors []string  `json:"vendors,omitempty"`
	Status  string    `json:"status"` // NORMAL, BLOCKED, FORCED, DNSSEC_PASS, ERROR
	Error   string    `json:"error,omitempty"`
}

type FilterCheckResult struct {
	CheckName   string                  `json:"check_name"`
	Domain      string                  `json:"domain"`
	Purpose     string                  `json:"purpose"`
	SystemDNS   *FilterProbeObservation `json:"system_dns,omitempty"`
	PublicUDP88 *FilterProbeObservation `json:"public_udp_8888,omitempty"`
	DoHBaseline *FilterProbeObservation `json:"doh_baseline,omitempty"`
	Summary     string                  `json:"summary"`
}

type ReachabilityCheck struct {
	Name      string `json:"name"`
	Protocol  string `json:"protocol"`
	Endpoint  string `json:"endpoint"`
	Reachable bool   `json:"reachable"`
	LatencyMs int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

type SuspectedProvider struct {
	Vendor   string   `json:"vendor"`
	Evidence []string `json:"evidence"`
}

type AuditVerdict struct {
	InterceptionStatus  string              `json:"interception_status"`
	InterceptorLocation string              `json:"interceptor_location"`
	LikelyFilterEngine  string              `json:"likely_filter_engine"`
	EDNSRoamingStatus   string              `json:"edns_roaming_status"`
	PortAuditSummary    string              `json:"port_audit_summary,omitempty"`
	UpstreamResolvers   []string            `json:"upstream_resolvers,omitempty"`
	SuspectedProviders  []SuspectedProvider `json:"suspected_providers"`
	FilteringSummary    []string            `json:"filtering_summary"`
}

func RunAudit(timeout time.Duration) *AuditReport {
	return RunAuditWithOptions(AuditOptions{Timeout: timeout})
}

func RunAuditWithOptions(opts AuditOptions) *AuditReport {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 3500 * time.Millisecond
	}
	start := time.Now()
	report := &AuditReport{
		Timestamp: time.Now().Format(time.RFC3339),
	}

	// Stage 1: Local Host & System DNS
	report.Host = gatherHostInfo(timeout)
	sysDNS := firstIPv4(report.Host.ConfiguredDNS)

	// Run Stages 2, 3, 4, 5, plus LAN Proxy Localization & Port Audit concurrently
	var wg sync.WaitGroup
	wg.Add(5)
	if !opts.SkipPorts {
		wg.Add(1)
	}

	go func() {
		defer wg.Done()
		report.EgressProbes = runEgressProbes(sysDNS, timeout)
		report.EgressIPs = enrichEgressIPs(report.EgressProbes, timeout)
	}()

	go func() {
		defer wg.Done()
		report.EDNSChecks = runEDNSProbes(timeout)
	}()

	go func() {
		defer wg.Done()
		report.FilterChecks = runFilterChecks(sysDNS, timeout)
	}()

	go func() {
		defer wg.Done()
		report.Reachability = runReachabilityChecks(timeout)
	}()

	go func() {
		defer wg.Done()
		report.ProxyFingerprint = runProxyLocalizationProbes(sysDNS, timeout)
	}()

	var portRes PortAuditReport
	if !opts.SkipPorts {
		go func() {
			defer wg.Done()
			portRes = RunPortAudit(PortAuditOptions{
				Timeout:    timeout,
				PortHost:   opts.PortHost,
				ExtraPorts: opts.ExtraPorts,
				DoHReach:   true,
			})
		}()
	}

	wg.Wait()

	if !opts.SkipPorts {
		// Check if any DoH succeeded for baseline fallback accuracy
		dohUp := false
		for _, rc := range report.Reachability {
			if rc.Protocol == "DoH" && rc.Reachable {
				dohUp = true
				break
			}
		}
		if !dohUp && opts.PortHost == "" {
			for i := range portRes.Results {
				if portRes.Results[i].Blocker == "TARGET_UNREACHABLE" {
					portRes.Results[i].Blocker = "ROUTER_OR_ISP (timeout/drop)"
				}
			}
			portRes.Summary = buildPortAuditSummary(portRes.Results, portRes.LocalUDPWarnings)
		}
		report.PortAudit = &portRes
	}

	report.Verdict = synthesizeVerdict(report)
	if report.PortAudit != nil {
		report.Verdict.PortAuditSummary = report.PortAudit.Summary
	}
	report.DurationMs = time.Since(start).Milliseconds()
	return report
}

func gatherHostInfo(timeout time.Duration) HostInfo {
	hostname, _ := os.Hostname()
	localIP := ""
	if conn, err := net.DialTimeout("udp", "8.8.8.8:53", timeout); err == nil {
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			localIP = ua.IP.String()
		}
		_ = conn.Close()
	}

	configured := GetConfiguredDNSServers()
	agents := DetectLocalAgents()

	loopbackActive := false
	if msg, err := BuildQuery("example.com", QTypeA, false); err == nil {
		if _, _, err := SendUDP(msg, "127.0.0.1", 53, 700*time.Millisecond); err == nil {
			loopbackActive = true
		}
	}

	return HostInfo{
		Hostname:          hostname,
		OutboundLocalIP:   localIP,
		ConfiguredDNS:     configured,
		LoopbackDNSActive: loopbackActive,
		LocalAgents:       agents,
	}
}

func firstIPv4(servers []string) string {
	for _, s := range servers {
		if addr, err := netip.ParseAddr(s); err == nil && addr.Is4() {
			return s
		}
	}
	return ""
}

func runEgressProbes(sysDNS string, timeout time.Duration) []EgressProbeResult {
	type targetSpec struct {
		name      string
		transport string
		addr      string
		isOpenDNS bool
	}
	var specs []targetSpec
	if sysDNS != "" {
		specs = append(specs, targetSpec{"System DNS (" + sysDNS + ")", "UDP/53", sysDNS, true})
	}
	specs = append(specs,
		targetSpec{"Cloudflare 1.1.1.1", "UDP/53", "1.1.1.1", false},
		targetSpec{"Google 8.8.8.8", "UDP/53", "8.8.8.8", false},
		targetSpec{"Quad9 9.9.9.9", "UDP/53", "9.9.9.9", false},
		targetSpec{"OpenDNS 208.67.222.222", "UDP/53", "208.67.222.222", true},
		targetSpec{"Cloudflare DoH", "DoH", "https://cloudflare-dns.com/dns-query", false},
		targetSpec{"Google DoH", "DoH", "https://dns.google/dns-query", false},
	)

	results := make([]EgressProbeResult, len(specs))
	var wg sync.WaitGroup
	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, spec targetSpec) {
			defer wg.Done()
			results[idx] = probeSingleEgress(spec.name, spec.transport, spec.addr, spec.isOpenDNS, timeout)
		}(i, sp)
	}
	wg.Wait()
	return results
}

func probeSingleEgress(name, transport, addr string, queryOpenDNSDebug bool, timeout time.Duration) EgressProbeResult {
	res := EgressProbeResult{Target: name, Transport: transport}
	query := func(qname string, qtype uint16) (*DNSMessage, int64, error) {
		msg, err := BuildQuery(qname, qtype, false)
		if err != nil {
			return nil, 0, err
		}
		var resp *DNSMessage
		var dur time.Duration
		if transport == "DoH" {
			resp, dur, err = SendDoH(msg, addr, timeout)
		} else {
			resp, dur, err = SendUDP(msg, addr, 53, timeout)
		}
		return resp, dur.Milliseconds(), err
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	var maxLat int64
	var firstErr string

	recordLat := func(l int64, err error) {
		mu.Lock()
		defer mu.Unlock()
		if l > maxLat {
			maxLat = l
		}
		if err != nil && firstErr == "" {
			firstErr = err.Error()
		}
	}

	wg.Add(3)
	go func() {
		defer wg.Done()
		resp, lat, err := query("whoami.ds.akahelp.net", QTypeTXT)
		recordLat(lat, err)
		if err == nil && resp != nil {
			var lines []string
			for _, rr := range resp.Answers {
				if rr.Type == QTypeTXT && len(rr.TXTs) > 0 {
					line := strings.Join(rr.TXTs, " ")
					lines = append(lines, line)
					if len(rr.TXTs) >= 2 {
						switch rr.TXTs[0] {
						case "ns":
							mu.Lock()
							res.EgressIP = rr.TXTs[1]
							mu.Unlock()
						case "ip":
							mu.Lock()
							res.PublicIP = rr.TXTs[1]
							mu.Unlock()
						case "ecs":
							mu.Lock()
							res.ECSSubnet = rr.TXTs[1]
							mu.Unlock()
						}
					}
				}
			}
			mu.Lock()
			res.AkamaiTXT = lines
			mu.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		resp, lat, err := query("o-o.myaddr.l.google.com", QTypeTXT)
		recordLat(lat, err)
		if err == nil && resp != nil {
			var lines []string
			for _, rr := range resp.Answers {
				if rr.Type == QTypeTXT && len(rr.TXTs) > 0 {
					joined := strings.Join(rr.TXTs, " ")
					lines = append(lines, joined)
					if strings.HasPrefix(joined, "edns0-client-subnet ") {
						mu.Lock()
						if res.ECSSubnet == "" {
							res.ECSSubnet = strings.TrimPrefix(joined, "edns0-client-subnet ")
						}
						mu.Unlock()
					} else if _, err := netip.ParseAddr(joined); err == nil {
						mu.Lock()
						if res.EgressIP == "" {
							res.EgressIP = joined
						}
						mu.Unlock()
					}
				}
			}
			mu.Lock()
			res.GoogleAddrTXT = lines
			mu.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		resp, lat, err := query("myip.opendns.com", QTypeA)
		recordLat(lat, err)
		if err == nil && resp != nil {
			for _, rr := range resp.Answers {
				if ip := DecodeIPString(rr); ip != "" {
					mu.Lock()
					res.OpenDNSMyIP = ip
					if res.PublicIP == "" {
						res.PublicIP = ip
					}
					mu.Unlock()
					break
				}
			}
		}
	}()

	if queryOpenDNSDebug {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, lat, err := query("debug.opendns.com", QTypeTXT)
			recordLat(lat, err)
			if err == nil && resp != nil {
				var lines []string
				for _, rr := range resp.Answers {
					if rr.Type == QTypeTXT && len(rr.TXTs) > 0 {
						lines = append(lines, strings.Join(rr.TXTs, " "))
					}
				}
				mu.Lock()
				res.OpenDNSDebugTXT = lines
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	res.LatencyMs = maxLat
	if res.EgressIP == "" && res.PublicIP == "" && len(res.AkamaiTXT) == 0 && len(res.GoogleAddrTXT) == 0 && firstErr != "" {
		res.Error = firstErr
	}
	return res
}

func enrichEgressIPs(probes []EgressProbeResult, timeout time.Duration) []EgressIPInfo {
	seen := make(map[string]bool)
	var ips []string
	addIP := func(ip string) {
		if ip == "" || seen[ip] {
			return
		}
		if _, err := netip.ParseAddr(ip); err == nil {
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	for _, p := range probes {
		addIP(p.EgressIP)
		for _, txt := range p.GoogleAddrTXT {
			if _, err := netip.ParseAddr(txt); err == nil {
				addIP(txt)
			}
		}
	}
	sort.Strings(ips)

	out := make([]EgressIPInfo, len(ips))
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		go func(idx int, targetIP string) {
			defer wg.Done()
			info := EgressIPInfo{IP: targetIP}
			if ptrName, err := ReversePTRName(targetIP); err == nil {
				if msg, err := BuildQuery(ptrName, QTypePTR, false); err == nil {
					if resp, _, err := SendDoH(msg, "https://cloudflare-dns.com/dns-query", timeout); err == nil {
						for _, rr := range resp.Answers {
							if rr.Type == QTypePTR && rr.Target != "" {
								info.PTR = rr.Target
								break
							}
						}
					}
				}
			}
			vendors := make(map[string]bool)
			for _, v := range MatchVendorByIP(targetIP) {
				vendors[v] = true
			}
			for _, v := range MatchVendorByHostname(info.PTR) {
				vendors[v] = true
			}
			for v := range vendors {
				info.Vendors = append(info.Vendors, v)
			}
			sort.Strings(info.Vendors)
			out[idx] = info
		}(i, ip)
	}
	wg.Wait()
	return out
}

func runEDNSProbes(timeout time.Duration) EDNSProbeSuite {
	var suite EDNSProbeSuite
	var wg sync.WaitGroup

	// 1. NSID checks (UDP vs DoH)
	nsidSpecs := []struct {
		label     string
		transport string
		target    string
	}{
		{"Cloudflare 1.1.1.1", "UDP/53", "1.1.1.1"},
		{"Cloudflare DoH", "DoH", "https://cloudflare-dns.com/dns-query"},
		{"Google 8.8.8.8", "UDP/53", "8.8.8.8"},
		{"Google DoH", "DoH", "https://dns.google/dns-query"},
		{"Quad9 9.9.9.9", "UDP/53", "9.9.9.9"},
		{"OpenDNS 208.67.222.222", "UDP/53", "208.67.222.222"},
	}
	suite.NSIDs = make([]NSIDResult, len(nsidSpecs))
	for i, sp := range nsidSpecs {
		wg.Add(1)
		go func(idx int, label, transport, target string) {
			defer wg.Done()
			r := NSIDResult{Target: label, Transport: transport}
			msg, err := BuildQuery("example.com", QTypeA, false, EncodeNSID(nil))
			if err != nil {
				r.Error = err.Error()
				suite.NSIDs[idx] = r
				return
			}
			var resp *DNSMessage
			var dur time.Duration
			if transport == "DoH" {
				resp, dur, err = SendDoH(msg, target, timeout)
			} else {
				resp, dur, err = SendUDP(msg, target, 53, timeout)
			}
			r.LatencyMs = dur.Milliseconds()
			if err != nil {
				r.Error = err.Error()
				suite.NSIDs[idx] = r
				return
			}
			if opt, ok := resp.OPT.FirstOption(OptNSID); ok {
				r.NSID, r.Hex = DecodeNSID(opt.Data)
			}
			suite.NSIDs[idx] = r
		}(i, sp.label, sp.transport, sp.target)
	}

	// 2. DNS Cookies
	cookieTargets := []struct{ label, ip string }{
		{"Cloudflare 1.1.1.1", "1.1.1.1"},
		{"Google 8.8.8.8", "8.8.8.8"},
		{"Quad9 9.9.9.9", "9.9.9.9"},
		{"OpenDNS 208.67.222.222", "208.67.222.222"},
	}
	suite.Cookies = make([]CookieResult, len(cookieTargets))
	for i, ct := range cookieTargets {
		wg.Add(1)
		go func(idx int, label, ip string) {
			defer wg.Done()
			r := CookieResult{Target: label}
			ck, err := EncodeCookie(nil)
			if err != nil {
				r.Error = err.Error()
				suite.Cookies[idx] = r
				return
			}
			msg, err := BuildQuery("example.com", QTypeA, false, ck)
			if err != nil {
				r.Error = err.Error()
				suite.Cookies[idx] = r
				return
			}
			resp, dur, err := SendUDP(msg, ip, 53, timeout)
			r.LatencyMs = dur.Milliseconds()
			if err != nil {
				r.Error = err.Error()
				suite.Cookies[idx] = r
				return
			}
			if opt, ok := resp.OPT.FirstOption(OptCookie); ok {
				_, sc, valid := DecodeCookie(opt.Data)
				if valid && sc != "" {
					r.HasServer = true
					r.ServerCookie = sc
				}
			}
			suite.Cookies[idx] = r
		}(i, ct.label, ct.ip)
	}

	// 3. Geo-ECS steering test via 8.8.8.8
	geoSpecs := []struct {
		region string
		ip     string
		prefix int
	}{
		{"US", "8.8.8.0", 24},
		{"EU", "193.0.14.0", 24},
	}
	suite.GeoECS = make([]GeoECSResult, len(geoSpecs))
	for i, gs := range geoSpecs {
		wg.Add(1)
		go func(idx int, region, ip string, pfx int) {
			defer wg.Done()
			r := GeoECSResult{Region: region, SentECS: fmt.Sprintf("%s/%d", ip, pfx)}
			ecsOpt, err := EncodeECS(ip, pfx, 0)
			if err != nil {
				r.Error = err.Error()
				suite.GeoECS[idx] = r
				return
			}
			m1, _ := BuildQuery("o-o.myaddr.l.google.com", QTypeTXT, false, ecsOpt)
			if resp, _, err := SendUDP(m1, "8.8.8.8", 53, timeout); err != nil {
				r.Error = err.Error()
			} else {
				for _, rr := range resp.Answers {
					if rr.Type == QTypeTXT && len(rr.TXTs) > 0 {
						r.MyAddrTXT = append(r.MyAddrTXT, strings.Join(rr.TXTs, " "))
					}
				}
			}
			m2, _ := BuildQuery("www.google.com", QTypeA, false, ecsOpt)
			if resp, _, err := SendUDP(m2, "8.8.8.8", 53, timeout); err == nil {
				for _, rr := range resp.Answers {
					if a := DecodeIPString(rr); a != "" {
						r.GoogleA = append(r.GoogleA, a)
					}
				}
			}
			suite.GeoECS[idx] = r
		}(i, gs.region, gs.ip, gs.prefix)
	}

	// 4. Live EDE (RFC 8914) on dnssec-failed.org
	edeTargets := []struct{ label, ip string }{
		{"Cloudflare 1.1.1.1", "1.1.1.1"},
		{"Google 8.8.8.8", "8.8.8.8"},
	}
	suite.EDEs = make([]EDEResult, len(edeTargets))
	for i, et := range edeTargets {
		wg.Add(1)
		go func(idx int, label, ip string) {
			defer wg.Done()
			r := EDEResult{Target: label}
			msg, _ := BuildQuery("dnssec-failed.org", QTypeA, true)
			resp, _, err := SendUDP(msg, ip, 53, timeout)
			if err != nil {
				r.Error = err.Error()
				suite.EDEs[idx] = r
				return
			}
			r.RCode = RCodeName(resp.Header.RCode)
			for _, opt := range resp.OPT.GetOptions(OptEDE) {
				if ede, err := DecodeEDE(opt.Data); err == nil {
					r.EDEs = append(r.EDEs, ede)
				}
			}
			suite.EDEs[idx] = r
		}(i, et.label, et.ip)
	}

	wg.Wait()
	return suite
}

func runFilterChecks(sysDNS string, timeout time.Duration) []FilterCheckResult {
	type checkSpec struct {
		name    string
		domain  string
		purpose string
		doBit   bool
	}
	specs := []checkSpec{
		{"Mozilla DoH Canary", "use-application-dns.net", "NXDOMAIN disables Firefox auto-DoH", false},
		{"iCloud Private Relay", "mask.icloud.com", "NXDOMAIN blocks Apple Private Relay", false},
		{"Ad-Blocker Test (DoubleClick)", "doubleclick.net", "Benign ad-network sinkhole & block-TTL fingerprint", false},
		{"Ad-Blocker Test (Google Ads)", "pagead2.googlesyndication.com", "Benign ad-network sinkhole & block-TTL fingerprint", false},
		{"Google SafeSearch", "www.google.com", "Checks for forced SafeSearch VIP/CNAME", false},
		{"Bing SafeSearch", "www.bing.com", "Checks for forced strict.bing.com", false},
		{"YouTube Restricted", "www.youtube.com", "Checks for restrict.youtube.com CNAME", false},
		{"Umbrella Phishing Test", "internetbadguys.com", "Benign phishing filter test domain", false},
		{"Cloudflare Malware Test", "malware.testcategory.com", "Benign malware filter test domain", false},
		{"DNSSEC Validation", "dnssec-failed.org", "SERVFAIL means DNSSEC validation is active", true},
	}

	results := make([]FilterCheckResult, len(specs))
	var wg sync.WaitGroup
	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, spec checkSpec) {
			defer wg.Done()
			res := FilterCheckResult{
				CheckName: spec.name,
				Domain:    spec.domain,
				Purpose:   spec.purpose,
			}
			var inner sync.WaitGroup
			if sysDNS != "" {
				inner.Add(1)
				go func() {
					defer inner.Done()
					res.SystemDNS = observeFilterDomain(spec.name, spec.domain, spec.doBit, "udp", sysDNS, timeout)
				}()
			}
			inner.Add(2)
			go func() {
				defer inner.Done()
				res.PublicUDP88 = observeFilterDomain(spec.name, spec.domain, spec.doBit, "udp", "8.8.8.8", timeout)
			}()
			go func() {
				defer inner.Done()
				res.DoHBaseline = observeFilterDomain(spec.name, spec.domain, spec.doBit, "doh", "https://cloudflare-dns.com/dns-query", timeout)
			}()
			inner.Wait()

			res.Summary = summarizeFilterCheck(res)
			results[idx] = res
		}(i, sp)
	}
	wg.Wait()
	return results
}

func observeFilterDomain(checkName, domain string, doBit bool, proto, target string, timeout time.Duration) *FilterProbeObservation {
	obs := &FilterProbeObservation{Status: "NORMAL", MinTTL: -1}
	msg, err := BuildQuery(domain, QTypeA, doBit)
	if err != nil {
		obs.Status = "ERROR"
		obs.Error = err.Error()
		return obs
	}
	var resp *DNSMessage
	if proto == "doh" {
		resp, _, err = SendDoH(msg, target, timeout)
	} else {
		resp, _, err = SendUDP(msg, target, 53, timeout)
	}
	if err != nil {
		obs.Status = "ERROR"
		obs.Error = err.Error()
		return obs
	}

	obs.RCode = RCodeName(resp.Header.RCode)
	vendorSet := make(map[string]bool)

	for _, rr := range resp.Answers {
		if ip := DecodeIPString(rr); ip != "" {
			if obs.MinTTL == -1 {
				obs.MinTTL = int64(rr.TTL)
			}
			obs.IPs = append(obs.IPs, ip)
			for _, v := range MatchVendorByIP(ip) {
				vendorSet[v] = true
			}
		} else if rr.Type == QTypeCNAME && rr.Target != "" {
			obs.CNAMEs = append(obs.CNAMEs, rr.Target)
			for _, v := range MatchVendorByHostname(rr.Target) {
				vendorSet[v] = true
			}
		}
	}
	for _, opt := range resp.OPT.GetOptions(OptEDE) {
		if ede, err := DecodeEDE(opt.Data); err == nil {
			obs.EDEs = append(obs.EDEs, ede)
			for _, v := range MatchVendorByString(ede.Text) {
				vendorSet[v] = true
			}
		}
	}

	for v := range vendorSet {
		obs.Vendors = append(obs.Vendors, v)
	}
	sort.Strings(obs.Vendors)

	// Classify observation
	switch checkName {
	case "DNSSEC Validation":
		if resp.Header.RCode == RCodeSERVFAIL {
			obs.Status = "DNSSEC_PASS"
		} else if resp.Header.RCode == RCodeNOERROR && len(obs.IPs) > 0 {
			obs.Status = "DNSSEC_BYPASSED"
		}
	case "Mozilla DoH Canary", "iCloud Private Relay", "Ad-Blocker Test (DoubleClick)", "Ad-Blocker Test (Google Ads)":
		if resp.Header.RCode == RCodeNXDOMAIN || resp.Header.RCode == RCodeREFUSED || hasSinkhole(obs.IPs) || len(obs.EDEs) > 0 {
			obs.Status = "BLOCKED"
		}
	case "Google SafeSearch":
		if containsStr(obs.IPs, "216.239.38.120") || containsSubstr(obs.CNAMEs, "forcesafesearch") {
			obs.Status = "FORCED"
		}
	case "Bing SafeSearch":
		if containsStr(obs.IPs, "204.79.197.220") || containsSubstr(obs.CNAMEs, "strict.bing.com") {
			obs.Status = "FORCED"
		}
	case "YouTube Restricted":
		if containsSubstr(obs.CNAMEs, "restrict.youtube.com") || containsSubstr(obs.CNAMEs, "restrictmoderate.youtube.com") {
			obs.Status = "FORCED"
		}
	case "Umbrella Phishing Test", "Cloudflare Malware Test":
		if resp.Header.RCode == RCodeNXDOMAIN || resp.Header.RCode == RCodeREFUSED || hasSinkhole(obs.IPs) || len(obs.EDEs) > 0 {
			obs.Status = "BLOCKED"
		} else if checkName == "Umbrella Phishing Test" {
			// Unfiltered internetbadguys.com resolves to 146.112.59.12; OpenDNS block pages use 146.112.61.* or opendns block CNAMEs.
			if containsSubstr(obs.IPs, "146.112.61.") || containsSubstr(obs.CNAMEs, "opendns") || containsSubstr(obs.CNAMEs, "umbrella") {
				obs.Status = "BLOCKED"
			}
		} else if checkName == "Cloudflare Malware Test" {
			// Unfiltered malware.testcategory.com resolves to 104.18.4.35 / 104.18.5.35; filtering returns 0.0.0.0 / NXDOMAIN / block page.
			for _, ip := range obs.IPs {
				if !strings.HasPrefix(ip, "104.18.") {
					obs.Status = "BLOCKED"
					break
				}
			}
		}
	}

	return obs
}

func summarizeFilterCheck(fc FilterCheckResult) string {
	isAbnormal := func(o *FilterProbeObservation) bool {
		return o != nil && o.Status != "NORMAL" && o.Status != "ERROR"
	}
	if fc.CheckName == "DNSSEC Validation" {
		sysPass := fc.SystemDNS != nil && fc.SystemDNS.Status == "DNSSEC_PASS"
		udpPass := fc.PublicUDP88 != nil && fc.PublicUDP88.Status == "DNSSEC_PASS"
		if sysPass || udpPass {
			return "Active (SERVFAIL returned on bogus DNSSEC)"
		}
		if fc.SystemDNS != nil && fc.SystemDNS.Status == "DNSSEC_BYPASSED" {
			return "WARN: DNSSEC validation bypassed or disabled"
		}
		return "Inconclusive"
	}

	sysHit := isAbnormal(fc.SystemDNS)
	udpHit := isAbnormal(fc.PublicUDP88)
	dohHit := isAbnormal(fc.DoHBaseline)

	if !sysHit && !udpHit && !dohHit {
		return "Not filtered (normal resolution)"
	}
	if udpHit && !dohHit {
		return fmt.Sprintf("INLINE TRANSPARENT FILTER (%s on UDP/53 to 8.8.8.8, bypassed by DoH)", fc.PublicUDP88.Status)
	}
	if sysHit && !udpHit {
		return fmt.Sprintf("SYSTEM DNS FILTER (%s on configured DNS only)", fc.SystemDNS.Status)
	}
	if sysHit && udpHit {
		return fmt.Sprintf("ACTIVE (%s on System DNS & UDP/53)", fc.SystemDNS.Status)
	}
	return fmt.Sprintf("DETECTED (DoH=%s)", fc.DoHBaseline.Status)
}

func runReachabilityChecks(timeout time.Duration) []ReachabilityCheck {
	type spec struct {
		name     string
		proto    string
		endpoint string
		sni      string
	}
	specs := []spec{
		{"Cloudflare DoH", "DoH", "https://cloudflare-dns.com/dns-query", ""},
		{"Google DoH", "DoH", "https://dns.google/dns-query", ""},
		{"Quad9 DoH", "DoH", "https://dns.quad9.net/dns-query", ""},
		{"Cloudflare DoT", "DoT", "1.1.1.1", "cloudflare-dns.com"},
		{"Google DoT", "DoT", "8.8.8.8", "dns.google"},
		{"Cloudflare TCP/53", "TCP/53", "1.1.1.1", ""},
	}
	out := make([]ReachabilityCheck, len(specs))
	var wg sync.WaitGroup
	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, s spec) {
			defer wg.Done()
			rc := ReachabilityCheck{Name: s.name, Protocol: s.proto, Endpoint: s.endpoint}
			msg, _ := BuildQuery("example.com", QTypeA, false)
			var dur time.Duration
			var err error
			switch s.proto {
			case "DoH":
				_, dur, err = SendDoH(msg, s.endpoint, timeout)
			case "DoT":
				_, dur, err = SendDoT(msg, s.endpoint, s.sni, timeout)
			case "TCP/53":
				_, dur, err = SendTCP(msg, s.endpoint, 53, timeout)
			}
			rc.LatencyMs = dur.Milliseconds()
			if err != nil {
				rc.Reachable = false
				rc.Error = err.Error()
			} else {
				rc.Reachable = true
			}
			out[idx] = rc
		}(i, sp)
	}
	wg.Wait()
	return out
}

func runProxyLocalizationProbes(sysDNS string, timeout time.Duration) ProxyFingerprint {
	pf := ProxyFingerprint{
		CachedUDP88Ms:     -1,
		TTL88:             -1,
		CachedUDP11Ms:     -1,
		TTL11:             -1,
		MinWanEncryptedMs: -1,
		LocationHint:      "NONE",
	}

	queryExample := func(ip string) (int64, int64, string, bool) {
		msg, err := BuildQuery("example.com", QTypeA, false)
		if err != nil {
			return -1, -1, "", false
		}
		resp, dur, err := SendUDP(msg, ip, 53, timeout)
		if err != nil || resp == nil {
			return -1, -1, "", false
		}
		for _, rr := range resp.Answers {
			if a := DecodeIPString(rr); a != "" {
				return dur.Milliseconds(), int64(rr.TTL), a, true
			}
		}
		return dur.Milliseconds(), -1, "", true
	}

	// Warm 8.8.8.8 then measure 2 cached lookups to minimize cold-socket jitter
	_, _, _, _ = queryExample("8.8.8.8")
	var ip88 string
	for i := 0; i < 2; i++ {
		ms, ttl, ip, ok := queryExample("8.8.8.8")
		if ok {
			if pf.CachedUDP88Ms == -1 || ms < pf.CachedUDP88Ms {
				pf.CachedUDP88Ms = ms
			}
			if ttl >= 0 {
				pf.TTL88 = ttl
				ip88 = ip
			}
		}
	}

	// Immediately query 1.1.1.1 to test whether both share one local cache
	ms11, ttl11, ip11, ok11 := queryExample("1.1.1.1")
	if ok11 {
		pf.CachedUDP11Ms = ms11
		pf.TTL11 = ttl11
	}
	if ip88 != "" && ip11 != "" && ip88 == ip11 && pf.TTL88 > 0 && pf.TTL11 > 0 {
		diff := pf.TTL88 - pf.TTL11
		if diff < 0 {
			diff = -diff
		}
		if diff <= 2 {
			pf.SharedCacheDetected = true
		}
	}

	// Non-intrusive CHAOS TXT version.bind probe
	chaosTargets := []string{"8.8.8.8"}
	if sysDNS != "" {
		chaosTargets = append([]string{sysDNS}, chaosTargets...)
	}
	for _, tgt := range chaosTargets {
		if msg, err := BuildQueryWithClass("version.bind", QTypeTXT, 3, false); err == nil {
			if resp, _, err := SendUDP(msg, tgt, 53, 800*time.Millisecond); err == nil && resp != nil {
				for _, rr := range resp.Answers {
					if rr.Type == QTypeTXT && len(rr.TXTs) > 0 {
						ver := strings.TrimSpace(strings.Join(rr.TXTs, " "))
						if ver != "" {
							pf.VersionBind = ver
							break
						}
					}
				}
			}
		}
		if pf.VersionBind != "" {
			break
		}
	}

	return pf
}

func synthesizeVerdict(report *AuditReport) AuditVerdict {
	var v AuditVerdict
	providerEvidence := make(map[string][]string)
	addEvidence := func(vendor, ev string) {
		for _, existing := range providerEvidence[vendor] {
			if existing == ev {
				return
			}
		}
		providerEvidence[vendor] = append(providerEvidence[vendor], ev)
	}

	// Local agents
	for _, ag := range report.Host.LocalAgents {
		addEvidence(ag.Vendor, fmt.Sprintf("Running local process: %s", ag.Process))
	}

	// Egress PTR / CIDR matches (only flag System DNS or unexpected non-native egresses)
	egressMap := make(map[string]EgressIPInfo)
	upstreamSet := make(map[string]bool)
	for _, info := range report.EgressIPs {
		egressMap[info.IP] = info
	}

	udpFailures := 0
	udpTotal := 0
	dohSuccess := 0
	var cfUDPEgress, googleUDPEgress string
	var openDNSMissingOnUDP bool

	for _, p := range report.EgressProbes {
		if p.Transport == "UDP/53" && !strings.HasPrefix(p.Target, "System DNS") {
			udpTotal++
			if p.Error != "" {
				udpFailures++
			}
		}
		if p.Transport == "DoH" && p.Error == "" {
			dohSuccess++
		}
		if p.Target == "Cloudflare 1.1.1.1" {
			cfUDPEgress = p.EgressIP
		}
		if p.Target == "Google 8.8.8.8" {
			googleUDPEgress = p.EgressIP
		}
		if p.Target == "OpenDNS 208.67.222.222" && p.OpenDNSMyIP == "" {
			openDNSMissingOnUDP = true
		}
		if len(p.OpenDNSDebugTXT) > 0 {
			addEvidence("Cisco Umbrella / OpenDNS", "debug.opendns.com TXT responded: "+strings.Join(p.OpenDNSDebugTXT, "; "))
		}
	}

	// Collect upstream resolvers observed on intercepted UDP/53 probes (including Geo-ECS IPs)
	recordUpstreamIP := func(ip string) {
		if ip == "" {
			return
		}
		if info, ok := egressMap[ip]; ok {
			for _, vend := range info.Vendors {
				if vend != "Local Sinkhole / Loopback" && vend != "Transparent UDP/53 DNS Proxy" {
					upstreamSet[vend] = true
				}
			}
		}
		for _, vend := range MatchVendorByIP(ip) {
			if vend != "Local Sinkhole / Loopback" && vend != "Transparent UDP/53 DNS Proxy" {
				upstreamSet[vend] = true
			}
		}
	}
	for _, p := range report.EgressProbes {
		if p.Transport == "UDP/53" {
			recordUpstreamIP(p.EgressIP)
			for _, t := range p.GoogleAddrTXT {
				if _, err := netip.ParseAddr(t); err == nil {
					recordUpstreamIP(t)
				}
			}
		}
	}
	for _, g := range report.EDNSChecks.GeoECS {
		for _, t := range g.MyAddrTXT {
			if _, err := netip.ParseAddr(t); err == nil {
				recordUpstreamIP(t)
			}
		}
	}
	for u := range upstreamSet {
		v.UpstreamResolvers = append(v.UpstreamResolvers, u)
	}
	sort.Strings(v.UpstreamResolvers)

	// Inspect NSID survival (UDP vs DoH)
	nsidByTarget := make(map[string]NSIDResult)
	for _, n := range report.EDNSChecks.NSIDs {
		nsidByTarget[n.Target] = n
	}
	cfNSIDStripped := nsidByTarget["Cloudflare DoH"].NSID != "" && nsidByTarget["Cloudflare 1.1.1.1"].NSID == "" && nsidByTarget["Cloudflare 1.1.1.1"].Error == ""
	gNSIDStripped := nsidByTarget["Google DoH"].NSID != "" && nsidByTarget["Google 8.8.8.8"].NSID == "" && nsidByTarget["Google 8.8.8.8"].Error == ""

	// Inspect Geo-ECS survival
	geoECSStripped := false
	if len(report.EDNSChecks.GeoECS) == 2 {
		us := report.EDNSChecks.GeoECS[0]
		eu := report.EDNSChecks.GeoECS[1]
		hasECS := func(lines []string) bool {
			for _, l := range lines {
				if strings.Contains(l, "edns0-client-subnet") {
					return true
				}
			}
			return false
		}
		if us.Error == "" && eu.Error == "" && !hasECS(us.MyAddrTXT) && !hasECS(eu.MyAddrTXT) &&
			strings.Join(us.MyAddrTXT, ",") == strings.Join(eu.MyAddrTXT, ",") {
			geoECSStripped = true
		}
	}

	// Check if 8.8.8.8 returned a non-Google egress IP or matched 1.1.1.1's egress IP
	hijackedGoogleEgress := false
	if googleUDPEgress != "" {
		vendors := MatchVendorByIP(googleUDPEgress)
		info := egressMap[googleUDPEgress]
		if len(info.Vendors) > 0 {
			vendors = info.Vendors
		}
		isGoogle := false
		for _, vend := range vendors {
			if strings.Contains(vend, "Google") {
				isGoogle = true
			}
		}
		if !isGoogle {
			hijackedGoogleEgress = true
			desc := googleUDPEgress
			if info.PTR != "" {
				desc += " (" + info.PTR + ")"
			}
			for _, vend := range vendors {
				addEvidence(vend, "UDP/53 to 8.8.8.8 exited upstream via "+desc)
			}
			if len(vendors) == 0 {
				addEvidence("Transparent UDP/53 DNS Proxy", "UDP/53 to 8.8.8.8 exited via unexpected IP "+desc)
			}
		}
	}
	if cfUDPEgress != "" && googleUDPEgress != "" && cfUDPEgress == googleUDPEgress {
		vendors := MatchVendorByIP(cfUDPEgress)
		info := egressMap[cfUDPEgress]
		if len(info.Vendors) > 0 {
			vendors = info.Vendors
		}
		desc := cfUDPEgress
		if info.PTR != "" {
			desc += " (" + info.PTR + ")"
		}
		for _, vend := range vendors {
			addEvidence(vend, "Both 1.1.1.1 and 8.8.8.8 UDP/53 exited upstream via "+desc)
		}
		if len(vendors) == 0 {
			addEvidence("Transparent UDP/53 DNS Proxy", "Both 1.1.1.1 and 8.8.8.8 UDP/53 exited via shared IP "+desc)
		}
	}

	// System DNS egress vendor tagging
	for _, p := range report.EgressProbes {
		if strings.HasPrefix(p.Target, "System DNS") && p.EgressIP != "" {
			vendors := MatchVendorByIP(p.EgressIP)
			info := egressMap[p.EgressIP]
			if len(info.Vendors) > 0 {
				vendors = info.Vendors
			}
			desc := p.EgressIP
			if info.PTR != "" {
				desc += " (" + info.PTR + ")"
			}
			for _, vend := range vendors {
				addEvidence(vend, "Configured System DNS exited upstream via "+desc)
			}
		}
	}

	// Inline filter difference & Ad-Blocker sinkhole TTL fingerprinting
	inlineFilterDetected := false
	doHCanaryBlocked := false
	adBlockSignature := ""

	inspectBlockSig := func(obs *FilterProbeObservation) string {
		if obs == nil || obs.Status != "BLOCKED" {
			return ""
		}
		if hasSinkhole(obs.IPs) {
			if obs.MinTTL == 10 {
				return "AdGuard Home (default 0.0.0.0 sinkhole, TTL=10)"
			}
			if obs.MinTTL == 2 {
				return "Pi-hole (default 0.0.0.0 sinkhole, TTL=2)"
			}
			if obs.MinTTL >= 0 {
				return fmt.Sprintf("DNS Ad-Blocker Sinkhole (%s, TTL=%d)", obs.IPs[0], obs.MinTTL)
			}
			return fmt.Sprintf("DNS Ad-Blocker Sinkhole (%s)", obs.IPs[0])
		}
		if obs.RCode == "NXDOMAIN" {
			return "DNS Ad-Blocker (NXDOMAIN)"
		}
		return ""
	}

	for _, fc := range report.FilterChecks {
		if fc.SystemDNS != nil && fc.SystemDNS.Status != "NORMAL" && fc.SystemDNS.Status != "ERROR" && fc.SystemDNS.Status != "DNSSEC_PASS" {
			for _, vend := range fc.SystemDNS.Vendors {
				addEvidence(vend, fmt.Sprintf("%s on System DNS (%s)", fc.CheckName, fc.SystemDNS.Status))
			}
		}
		if fc.PublicUDP88 != nil && fc.PublicUDP88.Status != "NORMAL" && fc.PublicUDP88.Status != "ERROR" && fc.PublicUDP88.Status != "DNSSEC_PASS" {
			for _, vend := range fc.PublicUDP88.Vendors {
				addEvidence(vend, fmt.Sprintf("%s on UDP/53 8.8.8.8 (%s)", fc.CheckName, fc.PublicUDP88.Status))
			}
		}
		if fc.CheckName == "Mozilla DoH Canary" &&
			((fc.PublicUDP88 != nil && fc.PublicUDP88.Status == "BLOCKED") || (fc.SystemDNS != nil && fc.SystemDNS.Status == "BLOCKED")) &&
			(fc.DoHBaseline == nil || fc.DoHBaseline.Status == "NORMAL") {
			doHCanaryBlocked = true
		}
		if strings.HasPrefix(fc.CheckName, "Ad-Blocker Test") && adBlockSignature == "" {
			if sig := inspectBlockSig(fc.PublicUDP88); sig != "" {
				adBlockSignature = sig
			} else if sig := inspectBlockSig(fc.SystemDNS); sig != "" {
				adBlockSignature = sig
			}
		}
		if fc.CheckName != "DNSSEC Validation" &&
			fc.PublicUDP88 != nil && fc.DoHBaseline != nil &&
			fc.PublicUDP88.Status != "NORMAL" && fc.PublicUDP88.Status != "ERROR" &&
			fc.DoHBaseline.Status == "NORMAL" {
			inlineFilterDetected = true
			v.FilteringSummary = append(v.FilteringSummary, fmt.Sprintf("%s: %s", fc.CheckName, fc.Summary))
		} else if fc.CheckName != "DNSSEC Validation" && fc.SystemDNS != nil &&
			fc.SystemDNS.Status != "NORMAL" && fc.SystemDNS.Status != "ERROR" {
			v.FilteringSummary = append(v.FilteringSummary, fmt.Sprintf("%s: %s", fc.CheckName, fc.Summary))
		}
	}

	// Finalize ProxyFingerprint hints
	minWan := int64(-1)
	for _, rc := range report.Reachability {
		if rc.Reachable && (rc.Protocol == "DoH" || rc.Protocol == "DoT") {
			if minWan == -1 || rc.LatencyMs < minWan {
				minWan = rc.LatencyMs
			}
		}
	}
	report.ProxyFingerprint.MinWanEncryptedMs = minWan
	report.ProxyFingerprint.MultiUpstreamForwarder = len(v.UpstreamResolvers) >= 2
	report.ProxyFingerprint.BlockSignature = adBlockSignature

	// Interception classification
	if udpTotal > 0 && udpFailures == udpTotal && dohSuccess > 0 {
		v.InterceptionStatus = "UDP53_BLOCKED"
		v.InterceptorLocation = "UDP53_BLOCKED"
		v.LikelyFilterEngine = "Network Firewall Blocking Outbound UDP/53"
		v.EDNSRoamingStatus = "UDP53_UNREACHABLE_USE_DOH_OR_DOT"
		v.FilteringSummary = append(v.FilteringSummary, "Outbound UDP/53 is blocked while DoH is reachable.")
	} else if cfNSIDStripped || gNSIDStripped || hijackedGoogleEgress || geoECSStripped || inlineFilterDetected || (openDNSMissingOnUDP && dohSuccess > 0) {
		v.InterceptionStatus = "TRANSPARENT_UDP53_INTERCEPTION"
		v.EDNSRoamingStatus = "STRIPPED_ON_UDP53_USE_DOH_OR_DOT"

		pf := &report.ProxyFingerprint
		minCached := pf.CachedUDP88Ms
		if pf.CachedUDP11Ms >= 0 && (minCached < 0 || pf.CachedUDP11Ms < minCached) {
			minCached = pf.CachedUDP11Ms
		}
		isLocalLAN := (minCached >= 0 && minCached <= 8) ||
			(pf.SharedCacheDetected && minCached >= 0 && minCached <= 25) ||
			(minCached >= 0 && pf.MinWanEncryptedMs >= 20 && minCached*2 < pf.MinWanEncryptedMs && pf.SharedCacheDetected) ||
			strings.Contains(adBlockSignature, "AdGuard Home") ||
			strings.Contains(adBlockSignature, "Pi-hole")
		if isLocalLAN {
			v.InterceptorLocation = "LOCAL_LAN_PROXY"
			pf.LocationHint = "LOCAL_LAN_PROXY"
			if strings.Contains(adBlockSignature, "AdGuard Home") {
				v.LikelyFilterEngine = "Local LAN DNS Ad-Blocker (likely AdGuard Home: 0.0.0.0 sinkhole, TTL=10)"
				addEvidence("Local LAN DNS Ad-Blocker (likely AdGuard Home)", adBlockSignature)
			} else if strings.Contains(adBlockSignature, "Pi-hole") {
				v.LikelyFilterEngine = "Local LAN DNS Ad-Blocker (likely Pi-hole: 0.0.0.0 sinkhole, TTL=2)"
				addEvidence("Local LAN DNS Ad-Blocker (likely Pi-hole)", adBlockSignature)
			} else if adBlockSignature != "" {
				v.LikelyFilterEngine = fmt.Sprintf("Local LAN DNS Ad-Blocker (%s)", adBlockSignature)
				addEvidence("Local LAN DNS Ad-Blocker", adBlockSignature)
			} else if doHCanaryBlocked && pf.MultiUpstreamForwarder {
				v.LikelyFilterEngine = "Local LAN DNS Forwarder / Ad-Blocker (e.g., AdGuard Home / Pi-hole — blocks DoH canary, multi-upstream)"
				addEvidence("Local LAN DNS Forwarder / Ad-Blocker", "Blocks Mozilla DoH canary & load-balances across multiple upstreams")
			} else if doHCanaryBlocked {
				v.LikelyFilterEngine = "Local LAN DNS Forwarder / Filter (blocks Mozilla DoH canary)"
				addEvidence("Local LAN DNS Forwarder / Filter", "Blocks Mozilla DoH canary on LAN UDP/53")
			} else {
				v.LikelyFilterEngine = "Local LAN Transparent DNS Forwarder / Cache"
				addEvidence("Local LAN Transparent DNS Forwarder", fmt.Sprintf("Cached 8.8.8.8 RTT=%dms vs WAN DoH/DoT=%dms", pf.CachedUDP88Ms, pf.MinWanEncryptedMs))
			}
			if pf.CachedUDP88Ms >= 0 {
				addEvidence(localProviderName(v.LikelyFilterEngine), fmt.Sprintf("Cached UDP/53 8.8.8.8 RTT = %d ms (WAN DoH/DoT = %d ms)", pf.CachedUDP88Ms, pf.MinWanEncryptedMs))
			}
			if pf.SharedCacheDetected {
				addEvidence(localProviderName(v.LikelyFilterEngine), fmt.Sprintf("1.1.1.1 and 8.8.8.8 share cached TTL (%d vs %d)", pf.TTL11, pf.TTL88))
			}
			if pf.MultiUpstreamForwarder {
				addEvidence(localProviderName(v.LikelyFilterEngine), "Multi-upstream forwarding detected: "+strings.Join(v.UpstreamResolvers, ", "))
			}
			if pf.VersionBind != "" {
				addEvidence(localProviderName(v.LikelyFilterEngine), "CHAOS version.bind: "+pf.VersionBind)
			}
			v.FilteringSummary = append(v.FilteringSummary, fmt.Sprintf("UDP/53 is transparently intercepted on the local LAN (cached 8.8.8.8 RTT=%dms vs WAN %dms).", pf.CachedUDP88Ms, pf.MinWanEncryptedMs))
		} else {
			v.InterceptorLocation = "UPSTREAM_ISP_OR_CLOUD_PROXY"
			pf.LocationHint = "UPSTREAM_ISP_OR_CLOUD_PROXY"
			v.LikelyFilterEngine = "ISP / Cloud Transparent DNS Proxy"
			if len(v.UpstreamResolvers) > 0 {
				v.LikelyFilterEngine += " (" + strings.Join(v.UpstreamResolvers, " / ") + ")"
			}
		}

		if cfNSIDStripped || gNSIDStripped {
			v.FilteringSummary = append(v.FilteringSummary, "EDNS0 NSID is present over DoH but stripped on UDP/53 (inline proxy).")
		}
		if geoECSStripped {
			v.FilteringSummary = append(v.FilteringSummary, "EDNS0 Client Subnet (Geo-ECS) is stripped/ignored on UDP/53.")
		}
	} else {
		v.InterceptionStatus = "CLEAN_UDP53"
		v.InterceptorLocation = "NONE"
		if adBlockSignature != "" {
			v.LikelyFilterEngine = "Configured System DNS Filter (" + adBlockSignature + ")"
		} else {
			v.LikelyFilterEngine = "None (direct UDP/53)"
		}
		v.EDNSRoamingStatus = "SURVIVES_UDP53"
	}

	if len(v.FilteringSummary) == 0 {
		v.FilteringSummary = append(v.FilteringSummary, "No DNS content blocking, SafeSearch forcing, or EDNS0 stripping detected.")
	}

	// Sort providers deterministically
	var names []string
	for name := range providerEvidence {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		v.SuspectedProviders = append(v.SuspectedProviders, SuspectedProvider{
			Vendor:   name,
			Evidence: providerEvidence[name],
		})
	}
	return v
}

func localProviderName(likelyEngine string) string {
	if strings.Contains(likelyEngine, "AdGuard Home") && !strings.Contains(likelyEngine, "e.g.") {
		return "Local LAN DNS Ad-Blocker (likely AdGuard Home)"
	}
	if strings.Contains(likelyEngine, "Pi-hole") && !strings.Contains(likelyEngine, "e.g.") {
		return "Local LAN DNS Ad-Blocker (likely Pi-hole)"
	}
	if strings.Contains(likelyEngine, "Ad-Blocker") {
		return "Local LAN DNS Forwarder / Ad-Blocker"
	}
	if strings.Contains(likelyEngine, "Filter") {
		return "Local LAN DNS Forwarder / Filter"
	}
	return "Local LAN Transparent DNS Forwarder"
}

func hasSinkhole(ips []string) bool {
	for _, ip := range ips {
		if IsSinkholeIP(ip) {
			return true
		}
	}
	return false
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func containsSubstr(slice []string, sub string) bool {
	lowSub := strings.ToLower(sub)
	for _, s := range slice {
		if strings.Contains(strings.ToLower(s), lowSub) {
			return true
		}
	}
	return false
}
