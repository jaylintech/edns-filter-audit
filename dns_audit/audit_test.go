package main

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func TestNameCompressionAndRoundTrip(t *testing.T) {
	// Build a packet with a compressed CNAME target pointing back to offset 12.
	qname, err := EncodeName("www.example.com")
	if err != nil {
		t.Fatalf("EncodeName failed: %v", err)
	}
	var pkt []byte
	pkt = append(pkt, 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
	pkt = append(pkt, qname...)
	pkt = append(pkt, 0x00, 0x05, 0x00, 0x01) // QTYPE=CNAME, QCLASS=IN
	// Answer: pointer to offset 12, TYPE=CNAME, CLASS=IN, TTL=60, RDLEN=2, RDATA=pointer to 12
	pkt = append(pkt, 0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, 0xC0, 0x0C)

	msg, err := DecodeMessage(pkt)
	if err != nil {
		t.Fatalf("DecodeMessage failed: %v", err)
	}
	if msg.Questions[0].QName != "www.example.com" {
		t.Fatalf("unexpected qname: %s", msg.Questions[0].QName)
	}
	if msg.Answers[0].Target != "www.example.com" {
		t.Fatalf("unexpected compressed CNAME target: %s", msg.Answers[0].Target)
	}
}

func TestCompressionLoopGuard(t *testing.T) {
	if _, _, err := DecodeName([]byte{0xC0, 0x00}, 0); err == nil {
		t.Fatal("expected error for pointer loop")
	}
}

func TestEDNSOptionsRoundTrip(t *testing.T) {
	ecs, err := EncodeECS("203.0.113.199", 24, 0)
	if err != nil {
		t.Fatalf("EncodeECS IPv4 failed: %v", err)
	}
	ecs6, err := EncodeECS("2001:db8:abcd:1234::1", 56, 0)
	if err != nil {
		t.Fatalf("EncodeECS IPv6 failed: %v", err)
	}
	ck, err := EncodeCookie([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	if err != nil {
		t.Fatalf("EncodeCookie failed: %v", err)
	}
	edeData := make([]byte, 2+len("Blocked"))
	binary.BigEndian.PutUint16(edeData[:2], 15)
	copy(edeData[2:], "Blocked")
	ede := EDNSOption{Code: OptEDE, Data: edeData}

	msg, err := BuildQuery("whoami.ds.akahelp.net", QTypeTXT, true, EncodeNSID([]byte("yyz06")), ecs, ecs6, ck, ede)
	if err != nil {
		t.Fatalf("BuildQuery failed: %v", err)
	}
	wire, err := EncodeMessage(msg)
	if err != nil {
		t.Fatalf("EncodeMessage failed: %v", err)
	}
	parsed, err := DecodeMessage(wire)
	if err != nil {
		t.Fatalf("DecodeMessage failed: %v", err)
	}
	if parsed.OPT == nil || !parsed.OPT.DOBit {
		t.Fatal("expected OPT with DO=true")
	}

	optNSID, ok := parsed.OPT.FirstOption(OptNSID)
	if !ok {
		t.Fatal("missing NSID")
	}
	nsidText, _ := DecodeNSID(optNSID.Data)
	if nsidText != "yyz06" {
		t.Fatalf("unexpected NSID: %q", nsidText)
	}

	ecsList := parsed.OPT.GetOptions(OptECS)
	if len(ecsList) != 2 {
		t.Fatalf("expected 2 ECS options, got %d", len(ecsList))
	}
	d4, err := DecodeECS(ecsList[0].Data)
	if err != nil || d4.Subnet != "203.0.113.0/24" {
		t.Fatalf("unexpected IPv4 ECS: %+v err=%v", d4, err)
	}
	d6, err := DecodeECS(ecsList[1].Data)
	if err != nil || d6.Subnet != "2001:db8:abcd:1200::/56" {
		t.Fatalf("unexpected IPv6 ECS: %+v err=%v", d6, err)
	}

	optEDE, ok := parsed.OPT.FirstOption(OptEDE)
	if !ok {
		t.Fatal("missing EDE")
	}
	de, err := DecodeEDE(optEDE.Data)
	if err != nil || de.Code != 15 || de.Text != "Blocked" {
		t.Fatalf("unexpected EDE: %+v err=%v", de, err)
	}
}

func TestTXTChunkDecoding(t *testing.T) {
	rdata := []byte{2, 'n', 's', 12, '1', '4', '7', '.', '7', '2', '.', '2', '4', '2', '.', '4'}
	chunks := DecodeTXTChunks(rdata)
	if len(chunks) != 2 || strings.Join(chunks, " ") != "ns 147.72.242.4" {
		t.Fatalf("unexpected TXT chunks: %#v", chunks)
	}
}

func TestReversePTRName(t *testing.T) {
	v4, err := ReversePTRName("147.72.242.4")
	if err != nil || v4 != "4.242.72.147.in-addr.arpa" {
		t.Fatalf("unexpected v4 PTR: %s err=%v", v4, err)
	}
	v6, err := ReversePTRName("2001:db8::1")
	if err != nil || !strings.HasSuffix(v6, ".ip6.arpa") || len(v6) < 64 {
		t.Fatalf("unexpected v6 PTR: %s err=%v", v6, err)
	}
}

func TestVendorFingerprintingAndVerdict(t *testing.T) {
	if v := MatchVendorByHostname("res700.rrdns.quad9.net."); !containsStr(v, "Quad9") {
		t.Fatalf("expected Quad9 match, got %v", v)
	}
	if v := MatchVendorByHostname("proxy.etp.akamai.com"); !containsStr(v, "Comcast SecurityEdge / Akamai Enterprise Threat Protector") {
		t.Fatalf("expected Comcast SecurityEdge match, got %v", v)
	}
	if v := MatchVendorByIP(net.ParseIP("162.158.125.12").String()); !containsStr(v, "Cloudflare / Cloudflare Gateway") {
		t.Fatalf("expected Cloudflare match, got %v", v)
	}
	if v := MatchVendorByIP("2400:cb00:11:1024::6ca2:dab6"); !containsStr(v, "Cloudflare / Cloudflare Gateway") {
		t.Fatalf("expected IPv6 Cloudflare match, got %v", v)
	}
	if v := MatchVendorByIP("2001:5e8:e0:3:9999::4"); !containsStr(v, "Quad9") {
		t.Fatalf("expected IPv6 Quad9 match, got %v", v)
	}
	if v := MatchVendorByIP("2607:f8b0:400d:c0f::12c"); !containsStr(v, "Google Public DNS") {
		t.Fatalf("expected IPv6 Google match, got %v", v)
	}

	// CHAOS class query wire round-trip
	cq, err := BuildQueryWithClass("version.bind", QTypeTXT, 3, false)
	if err != nil {
		t.Fatalf("BuildQueryWithClass failed: %v", err)
	}
	cwire, err := EncodeMessage(cq)
	if err != nil {
		t.Fatalf("EncodeMessage CHAOS failed: %v", err)
	}
	cparsed, err := DecodeMessage(cwire)
	if err != nil || cparsed.Questions[0].QClass != 3 {
		t.Fatalf("expected QClass=3 after round-trip, got %+v err=%v", cparsed, err)
	}

	agents := matchKnownAgents([]string{"svchost.exe", "UmbrellaRoamingClient.exe", "warp-svc.exe"})
	if len(agents) != 2 {
		t.Fatalf("expected 2 matched agents, got %+v", agents)
	}

	// Verdict synthesis: LOCAL_LAN_PROXY + AdGuard Home (0.0.0.0 TTL=10) + IPv6 Cloudflare upstream
	rep := &AuditReport{
		EgressProbes: []EgressProbeResult{
			{Target: "Cloudflare 1.1.1.1", Transport: "UDP/53", EgressIP: "2400:cb00:11:1024::6ca2:dab6"},
			{Target: "Google 8.8.8.8", Transport: "UDP/53", EgressIP: "2400:cb00:11:1024::6ca2:dab6"},
			{Target: "Cloudflare DoH", Transport: "DoH", PublicIP: "146.135.0.40"},
		},
		EgressIPs: []EgressIPInfo{
			{IP: "2400:cb00:11:1024::6ca2:dab6", Vendors: []string{"Cloudflare / Cloudflare Gateway"}},
		},
		EDNSChecks: EDNSProbeSuite{
			NSIDs: []NSIDResult{
				{Target: "Cloudflare 1.1.1.1", Transport: "UDP/53", NSID: ""},
				{Target: "Cloudflare DoH", Transport: "DoH", NSID: "yyz06"},
			},
		},
		ProxyFingerprint: ProxyFingerprint{
			CachedUDP88Ms:       1,
			TTL88:               120,
			CachedUDP11Ms:       1,
			TTL11:               120,
			SharedCacheDetected: true,
		},
		Reachability: []ReachabilityCheck{
			{Name: "Cloudflare DoH", Protocol: "DoH", Reachable: true, LatencyMs: 45},
		},
		FilterChecks: []FilterCheckResult{
			{
				CheckName:   "Ad-Blocker Test (DoubleClick)",
				PublicUDP88: &FilterProbeObservation{Status: "BLOCKED", RCode: "NOERROR", IPs: []string{"0.0.0.0"}, MinTTL: 10},
				DoHBaseline: &FilterProbeObservation{Status: "NORMAL", RCode: "NOERROR", IPs: []string{"142.250.1.1"}, MinTTL: 300},
			},
			{
				CheckName: "Umbrella Phishing Test",
				SystemDNS: &FilterProbeObservation{Status: "NORMAL", Vendors: []string{"Cisco Umbrella / OpenDNS"}},
			},
		},
	}
	verdict := synthesizeVerdict(rep)
	if verdict.InterceptionStatus != "TRANSPARENT_UDP53_INTERCEPTION" {
		t.Fatalf("expected TRANSPARENT_UDP53_INTERCEPTION, got %s", verdict.InterceptionStatus)
	}
	if verdict.InterceptorLocation != "LOCAL_LAN_PROXY" {
		t.Fatalf("expected LOCAL_LAN_PROXY, got %s", verdict.InterceptorLocation)
	}
	if !strings.Contains(verdict.LikelyFilterEngine, "AdGuard Home") {
		t.Fatalf("expected AdGuard Home diagnosis, got %s", verdict.LikelyFilterEngine)
	}
	if verdict.EDNSRoamingStatus != "STRIPPED_ON_UDP53_USE_DOH_OR_DOT" {
		t.Fatalf("expected STRIPPED_ON_UDP53_USE_DOH_OR_DOT, got %s", verdict.EDNSRoamingStatus)
	}
	for _, sp := range verdict.SuspectedProviders {
		if sp.Vendor == "Cisco Umbrella / OpenDNS" {
			t.Fatalf("unexpected false-positive provider from NORMAL probe: %+v", sp)
		}
	}

	// Pi-hole TTL=2 fingerprint test
	rep.FilterChecks[0].PublicUDP88.MinTTL = 2
	verdictPi := synthesizeVerdict(rep)
	if !strings.Contains(verdictPi.LikelyFilterEngine, "Pi-hole") {
		t.Fatalf("expected Pi-hole diagnosis for TTL=2, got %s", verdictPi.LikelyFilterEngine)
	}
}
