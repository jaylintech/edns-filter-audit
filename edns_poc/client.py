"""CLI tool for EDNS0 Roaming Identity POC: local demo, roaming queries, and live internet probes."""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
from typing import Any

from .dns_wire import (
    DEFAULT_ROAMING_SECRET,
    OPT_CANARY,
    OPT_COOKIE,
    OPT_ECS,
    OPT_EDE,
    OPT_NSID,
    OPT_ROAMING_ID,
    OPT_UMBRELLA,
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_BY_NAME,
    QTYPE_NS,
    QTYPE_TXT,
    RCODE_NAMES,
    DNSMessage,
    EDNSOption,
    build_query,
    decode_a,
    decode_aaaa,
    decode_canary,
    decode_cookie,
    decode_ecs,
    decode_ede,
    decode_nsid,
    decode_txt,
    encode_canary,
    encode_cookie,
    encode_ecs,
    encode_nsid,
    encode_roaming_identity,
    encode_umbrella_tlv,
    format_opt_hexdump,
    send_doh_dns,
    send_udp_dns,
)
from .middlebox import MiddleboxProxy
from .server import EDNSIdentityServer


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _banner(title: str) -> None:
    print()
    print("=" * 78)
    print(f" {title}")
    print("=" * 78)


def _extract_answers(resp: DNSMessage) -> list[str]:
    out: list[str] = []
    for rr in resp.answers:
        if rr.rtype == QTYPE_A and len(rr.rdata) == 4:
            out.append(f"A {decode_a(rr.rdata)}")
        elif rr.rtype == QTYPE_AAAA and len(rr.rdata) == 16:
            out.append(f"AAAA {decode_aaaa(rr.rdata)}")
        elif rr.rtype == QTYPE_TXT:
            out.append(f"TXT {decode_txt(rr.rdata)}")
        else:
            out.append(f"TYPE({rr.rtype}) {rr.rdata.hex()}")
    return out


def _extract_edns_summary(resp: DNSMessage) -> dict[str, Any]:
    if resp.opt is None:
        return {"edns_present": False, "options": []}
    summary: dict[str, Any] = {
        "edns_present": True,
        "udp_payload_size": resp.opt.udp_payload_size,
        "do_bit": resp.opt.do_bit,
        "option_codes": [o.code for o in resp.opt.options],
        "nsid": None,
        "cookie": None,
        "ecs": None,
        "canary": None,
        "ede": [],
    }
    for opt in resp.opt.options:
        if opt.code == OPT_NSID:
            summary["nsid"] = decode_nsid(opt.data)
        elif opt.code == OPT_COOKIE:
            summary["cookie"] = decode_cookie(opt.data)
        elif opt.code == OPT_ECS:
            summary["ecs"] = decode_ecs(opt.data)
        elif opt.code == OPT_CANARY:
            summary["canary"] = decode_canary(opt.data)
        elif opt.code == OPT_EDE:
            summary["ede"].append(decode_ede(opt.data))
    return summary


def _build_roaming_options(
    user: str,
    org: str,
    device: str,
    ecs: str | None,
    canary_token: str | None,
    include_umbrella: bool,
    secret: bytes,
    local_ip: str = "192.168.10.42",
) -> list[EDNSOption]:
    opts: list[EDNSOption] = [
        encode_nsid(),
        encode_cookie(),
        encode_roaming_identity(
            {
                "org": org,
                "user": user,
                "device": device,
                "host": f"{user}-laptop",
                "local_ip": local_ip,
            },
            secret=secret,
        ),
    ]
    if ecs:
        ip_part, _, prefix_part = ecs.partition("/")
        prefix = int(prefix_part) if prefix_part else None
        opts.append(encode_ecs(ip_part, src_prefix=prefix))
    if include_umbrella:
        opts.append(
            encode_umbrella_tlv(
                org_id=8472910,
                device_id_hex="0102030405060708",
                local_ip=local_ip,
                user_id=1001 if user == "alice" else 1002,
            )
        )
    if canary_token:
        opts.append(encode_canary(canary_token))
    return opts


def _diagnose_stripping(
    sent_opts: list[EDNSOption],
    resp: DNSMessage,
    canary_token: str | None,
    whoami_obs: dict[str, Any] | None = None,
) -> list[str]:
    findings: list[str] = []
    sent_codes = {o.code for o in sent_opts}
    edns = _extract_edns_summary(resp)

    if not edns["edns_present"]:
        findings.append("STRIPPING DETECTED: Entire OPT pseudo-RR was stripped by an intermediary.")
        return findings

    if OPT_NSID in sent_codes and edns["nsid"] is None:
        findings.append("STRIPPING DETECTED: Option 3 (NSID) was stripped from query or response.")
    if OPT_COOKIE in sent_codes and edns["cookie"] is None:
        findings.append("STRIPPING DETECTED: Option 10 (COOKIE) was stripped from query or response.")
    if canary_token and edns["canary"] != canary_token:
        findings.append(f"STRIPPING DETECTED: Option 65002 (CANARY) did not survive round-trip (expected '{canary_token}').")

    if whoami_obs is not None:
        seen = set(whoami_obs.get("option_codes_seen", []))
        missing = sorted(sent_codes - seen)
        if missing:
            findings.append(f"SERVER-SIDE STRIP CONFIRMATION: Server never received option codes {missing}.")
        if whoami_obs.get("attribution_status") != "VERIFIED_USER":
            findings.append(f"ATTRIBUTION DEGRADED: Server reported status={whoami_obs.get('attribution_status')}.")

    if not findings:
        findings.append("CLEAN PATH: All sent EDNS0 options, canary, NSID, and roaming identity survived intact.")
    return findings


def run_demo() -> int:
    _banner("EDNS0 Deep-Dive POC: Automated 5-Scenario Local Lab")

    with (
        EDNSIdentityServer(verbose=False) as srv,
        MiddleboxProxy("127.0.0.1", srv.udp_port, mode="security-edge") as edge_proxy,
        MiddleboxProxy("127.0.0.1", srv.udp_port, mode="strip-all-edns") as legacy_fw,
    ):
        print(f"Server UDP : 127.0.0.1:{srv.udp_port}")
        print(f"Server DoH : {srv.doh_url}")
        print(f"SecurityEdge Proxy : 127.0.0.1:{edge_proxy.listen_port} (mode=security-edge)")
        print(f"Legacy FW Proxy    : 127.0.0.1:{legacy_fw.listen_port} (mode=strip-all-edns)")

        # ------------------------------------------------------------------
        # Scenario 1: Direct Roaming Client (UDP) + Wire Hexdump
        # ------------------------------------------------------------------
        _banner("Scenario 1: Direct Roaming Client Attribution (UDP)")
        canary1 = "canary-direct-01"
        opts1 = _build_roaming_options(
            user="alice",
            org="acme-sec",
            device="win11-corp-042",
            ecs="203.0.113.55/24",
            canary_token=canary1,
            include_umbrella=True,
            secret=DEFAULT_ROAMING_SECRET,
        )
        q1 = build_query("whoami.edns.poc", qtype=QTYPE_TXT, options=opts1)
        print(format_opt_hexdump(q1.opt))  # type: ignore[arg-type]
        resp1, ms1 = send_udp_dns(q1, "127.0.0.1", srv.udp_port)
        obs1 = json.loads(decode_txt(resp1.answers[0].rdata))
        print(f"\nResponse ({ms1:.2f} ms, RCODE={RCODE_NAMES[resp1.header.rcode]}):")
        print(f"  Server Attribution : {obs1['attribution_status']}")
        print(f"  Verified User/Org  : {obs1['roaming_identity']['fields']['user']} @ {obs1['roaming_identity']['fields']['org']}")
        print(f"  HMAC Valid / Fresh : {obs1['roaming_identity']['hmac_valid']} / {obs1['roaming_identity']['fresh']}")
        print(f"  Umbrella 0x6942    : org_id={obs1['umbrella_tlv']['org_id']}, device={obs1['umbrella_tlv']['device_id']}")
        print(f"  ECS Observed       : {obs1['ecs']['subnet']}")
        print(f"  Server NSID        : {_extract_edns_summary(resp1)['nsid']['text']}")
        for line in _diagnose_stripping(opts1, resp1, canary1, obs1):
            print(f"  [StripCheck] {line}")

        # ------------------------------------------------------------------
        # Scenario 2: Per-User Policy Enforcement + RFC 8914 EDE
        # ------------------------------------------------------------------
        _banner("Scenario 2: Same Source IP, Different EDNS0 Users -> Per-User Policy + EDE")
        for username in ("alice", "bob"):
            opts_u = _build_roaming_options(
                user=username,
                org="acme-sec",
                device=f"{username}-dev",
                ecs="203.0.113.55/24",
                canary_token=None,
                include_umbrella=False,
                secret=DEFAULT_ROAMING_SECRET,
            )
            qu = build_query("social.example.test", qtype=QTYPE_A, options=opts_u)
            ru, _ = send_udp_dns(qu, "127.0.0.1", srv.udp_port)
            edns_u = _extract_edns_summary(ru)
            ans_u = _extract_answers(ru)
            print(f"User '{username}' querying social.example.test -> RCODE={RCODE_NAMES[ru.header.rcode]} Answers={ans_u}")
            for ede in edns_u["ede"]:
                print(f"  RFC 8914 EDE: Code {ede['code']} ({ede['name']}) -> {ede['text']}")

        # ------------------------------------------------------------------
        # Scenario 3: Comcast SecurityEdge Simulation
        # ------------------------------------------------------------------
        _banner("Scenario 3: Transparent Middlebox Stripping (Comcast SecurityEdge Simulation)")
        canary3 = "canary-edge-03"
        opts3 = _build_roaming_options(
            user="alice",
            org="acme-sec",
            device="win11-corp-042",
            ecs="203.0.113.55/24",
            canary_token=canary3,
            include_umbrella=True,
            secret=DEFAULT_ROAMING_SECRET,
        )
        q3 = build_query("whoami.edns.poc", qtype=QTYPE_TXT, options=opts3)
        resp3, ms3 = send_udp_dns(q3, "127.0.0.1", edge_proxy.listen_port)
        obs3 = json.loads(decode_txt(resp3.answers[0].rdata))
        edns3 = _extract_edns_summary(resp3)
        print(f"Via SecurityEdge Proxy ({ms3:.2f} ms):")
        print(f"  Proxy Stripped Counts : {dict(edge_proxy.stats['options_stripped_counts'])}")
        print(f"  Server Saw Options    : {obs3['option_codes_seen']}")
        print(f"  Server Attribution    : {obs3['attribution_status']}")
        for ede in edns3["ede"]:
            print(f"  RFC 8914 EDE          : Code {ede['code']} ({ede['name']}) -> {ede['text']}")
        for line in _diagnose_stripping(opts3, resp3, canary3, obs3):
            print(f"  [StripCheck] {line}")

        q3_policy = build_query("internal.corp.test", qtype=QTYPE_A, options=opts3)
        resp3_pol, _ = send_udp_dns(q3_policy, "127.0.0.1", edge_proxy.listen_port)
        print(f"  Policy Impact on internal.corp.test -> RCODE={RCODE_NAMES[resp3_pol.header.rcode]}, EDE={_extract_edns_summary(resp3_pol)['ede']}")

        # ------------------------------------------------------------------
        # Scenario 4: Legacy Firewall Stripping Entire OPT Pseudo-RR
        # ------------------------------------------------------------------
        _banner("Scenario 4: Legacy Firewall / Resolver Stripping Entire EDNS0 OPT RR")
        canary4 = "canary-fw-04"
        q4 = build_query("whoami.edns.poc", qtype=QTYPE_TXT, options=opts3)
        resp4, ms4 = send_udp_dns(q4, "127.0.0.1", legacy_fw.listen_port)
        obs4 = json.loads(decode_txt(resp4.answers[0].rdata))
        print(f"Via Legacy Firewall ({ms4:.2f} ms):")
        print(f"  Server edns_present   : {obs4['edns_present']}")
        print(f"  Server Attribution    : {obs4['attribution_status']}")
        for line in _diagnose_stripping(opts3, resp4, canary4, obs4):
            print(f"  [StripCheck] {line}")

        # ------------------------------------------------------------------
        # Scenario 5: Defeating Middlebox Stripping via RFC 8484 DoH
        # ------------------------------------------------------------------
        _banner("Scenario 5: Bypassing Middlebox Stripping via Encrypted DoH (RFC 8484)")
        canary5 = "canary-doh-05"
        opts5 = _build_roaming_options(
            user="alice",
            org="acme-sec",
            device="win11-corp-042",
            ecs="203.0.113.55/24",
            canary_token=canary5,
            include_umbrella=True,
            secret=DEFAULT_ROAMING_SECRET,
        )
        q5 = build_query("whoami.edns.poc", qtype=QTYPE_TXT, options=opts5)
        resp5, ms5 = send_doh_dns(q5, srv.doh_url)
        obs5 = json.loads(decode_txt(resp5.answers[0].rdata))
        print(f"Via DoH ({ms5:.2f} ms -> {srv.doh_url}):")
        print(f"  Transport             : {obs5['transport']}")
        print(f"  Server Saw Options    : {obs5['option_codes_seen']}")
        print(f"  Server Attribution    : {obs5['attribution_status']}")
        print(f"  HMAC Valid / Fresh    : {obs5['roaming_identity']['hmac_valid']} / {obs5['roaming_identity']['fresh']}")
        for line in _diagnose_stripping(opts5, resp5, canary5, obs5):
            print(f"  [StripCheck] {line}")

    return 0


def run_roam(args: argparse.Namespace) -> int:
    _banner(f"EDNS0 Roaming Query -> {args.qname} ({args.qtype})")
    qtype = QTYPE_BY_NAME.get(args.qtype.upper())
    if qtype is None:
        print(f"Unsupported qtype: {args.qtype}", file=sys.stderr)
        return 2

    canary = f"canary-{os.urandom(4).hex()}"
    opts = _build_roaming_options(
        user=args.user,
        org=args.org,
        device=args.device,
        ecs=args.ecs,
        canary_token=canary,
        include_umbrella=args.include_umbrella,
        secret=args.secret.encode("utf-8"),
    )
    msg = build_query(args.qname, qtype=qtype, options=opts)

    if args.hexdump and msg.opt is not None:
        print(format_opt_hexdump(msg.opt))
        print()

    if args.doh_url:
        resp, ms = send_doh_dns(msg, args.doh_url)
    else:
        host, _, port_s = args.server.rpartition(":")
        if not host:
            host, port = args.server, 53
        else:
            port = int(port_s)
        resp, ms = send_udp_dns(msg, host, port)

    print(f"Response in {ms:.2f} ms | RCODE={RCODE_NAMES.get(resp.header.rcode, resp.header.rcode)}")
    for ans in _extract_answers(resp):
        print(f"  Answer: {ans}")

    edns = _extract_edns_summary(resp)
    print(f"  EDNS Present: {edns['edns_present']} | Option Codes: {edns.get('option_codes', [])}")
    if edns.get("nsid"):
        print(f"  NSID: {edns['nsid']['text']} (hex={edns['nsid']['hex']})")
    if edns.get("cookie"):
        print(f"  Cookie: client={edns['cookie']['client_cookie']} server={edns['cookie']['server_cookie']}")
    if edns.get("ecs"):
        print(f"  ECS Scope Reply: {edns['ecs']}")
    for ede in edns.get("ede", []):
        print(f"  EDE: {ede['code']} ({ede['name']}) - {ede['text']}")

    whoami_obs = None
    if args.qname.rstrip(".").lower() == "whoami.edns.poc" and resp.answers and resp.answers[0].rtype == QTYPE_TXT:
        try:
            whoami_obs = json.loads(decode_txt(resp.answers[0].rdata))
            print("\nServer Attribution JSON:")
            print(json.dumps(whoami_obs, indent=2))
        except Exception:
            pass

    print("\nStrip Diagnosis:")
    for line in _diagnose_stripping(opts, resp, canary, whoami_obs):
        print(f"  {line}")
    return 0


def _safe_udp(qname: str, qtype: int, server: str, options: list[EDNSOption] | None = None, do_bit: bool = False) -> tuple[DNSMessage | None, float, str | None]:
    try:
        msg = build_query(qname, qtype=qtype, options=options or [], do_bit=do_bit)
        resp, ms = send_udp_dns(msg, server, 53, timeout=3.5)
        return resp, ms, None
    except Exception as exc:
        return None, 0.0, f"{type(exc).__name__}: {exc}"


def _safe_doh(qname: str, qtype: int, url: str, options: list[EDNSOption] | None = None, do_bit: bool = False) -> tuple[DNSMessage | None, float, str | None]:
    try:
        msg = build_query(qname, qtype=qtype, options=options or [], do_bit=do_bit)
        resp, ms = send_doh_dns(msg, url, timeout=4.5)
        return resp, ms, None
    except Exception as exc:
        return None, 0.0, f"{type(exc).__name__}: {exc}"


def run_probe_live() -> int:
    _banner("Live Internet EDNS0 Reconnaissance Suite")

    # ------------------------------------------------------------------
    # 1. Public IP & ECS Reflection
    # ------------------------------------------------------------------
    print("\n[1] Public IP & ECS Reflection (UDP/53 vs DoH)")
    reflection_targets = [
        ("Google UDP (8.8.8.8)", "udp", "8.8.8.8", "o-o.myaddr.l.google.com", QTYPE_TXT),
        ("Google DoH", "doh", "https://dns.google/dns-query", "o-o.myaddr.l.google.com", QTYPE_TXT),
        ("Akamai via Google (8.8.8.8)", "udp", "8.8.8.8", "whoami.ds.akahelp.net", QTYPE_TXT),
        ("Akamai via Cloudflare (1.1.1.1)", "udp", "1.1.1.1", "whoami.ds.akahelp.net", QTYPE_TXT),
        ("OpenDNS Public IP (208.67.222.222)", "udp", "208.67.222.222", "myip.opendns.com", QTYPE_A),
        ("Cloudflare DoH (whoami)", "doh", "https://cloudflare-dns.com/dns-query", "whoami.ds.akahelp.net", QTYPE_TXT),
    ]
    udp_akahelp_ns: str | None = None
    doh_akahelp_ns: str | None = None
    opendns_ip: str | None = None

    for label, proto, target, qname, qtype in reflection_targets:
        opts = [encode_nsid()]
        if proto == "udp":
            resp, ms, err = _safe_udp(qname, qtype, target, options=opts)
        else:
            resp, ms, err = _safe_doh(qname, qtype, target, options=opts)
        if err or resp is None:
            print(f"  - {label:<34}: ERROR ({err})")
            continue
        ans = _extract_answers(resp)
        if "OpenDNS" in label and resp.answers and resp.answers[0].rtype == QTYPE_A:
            opendns_ip = decode_a(resp.answers[0].rdata)
        if "Akamai via Cloudflare" in label:
            udp_akahelp_ns = " | ".join(ans)
        if "Cloudflare DoH" in label:
            doh_akahelp_ns = " | ".join(ans)
        print(f"  - {label:<34} ({ms:5.1f} ms): {ans}")

    # ------------------------------------------------------------------
    # 2. Anycast PoP Discovery via NSID (Option 3)
    # ------------------------------------------------------------------
    print("\n[2] Anycast PoP Discovery via NSID (RFC 5001 Option 3)")
    nsid_targets = [
        ("Cloudflare UDP 1.1.1.1", "udp", "1.1.1.1"),
        ("Cloudflare DoH", "doh", "https://cloudflare-dns.com/dns-query"),
        ("Google UDP 8.8.8.8", "udp", "8.8.8.8"),
        ("Google DoH", "doh", "https://dns.google/dns-query"),
        ("Quad9 UDP 9.9.9.9", "udp", "9.9.9.9"),
        ("OpenDNS UDP 208.67.222.222", "udp", "208.67.222.222"),
    ]
    nsid_results: dict[str, str | None] = {}
    for label, proto, target in nsid_targets:
        opts = [encode_nsid()]
        if proto == "udp":
            resp, ms, err = _safe_udp("example.com", QTYPE_A, target, options=opts)
        else:
            resp, ms, err = _safe_doh("example.com", QTYPE_A, target, options=opts)
        if err or resp is None:
            print(f"  - {label:<28}: ERROR ({err})")
            nsid_results[label] = None
            continue
        edns = _extract_edns_summary(resp)
        nsid = edns.get("nsid")
        if nsid:
            nsid_results[label] = nsid["text"]
            print(f"  - {label:<28} ({ms:5.1f} ms): NSID='{nsid['text']}' (hex={nsid['hex']})")
        else:
            nsid_results[label] = None
            print(f"  - {label:<28} ({ms:5.1f} ms): <no NSID returned>")

    # ------------------------------------------------------------------
    # 3. DNS Cookies (RFC 7873 Option 10)
    # ------------------------------------------------------------------
    print("\n[3] DNS Cookies Support (RFC 7873 Option 10)")
    for label, ip in (("Cloudflare 1.1.1.1", "1.1.1.1"), ("Google 8.8.8.8", "8.8.8.8"), ("Quad9 9.9.9.9", "9.9.9.9"), ("OpenDNS 208.67.222.222", "208.67.222.222")):
        resp, ms, err = _safe_udp("example.com", QTYPE_A, ip, options=[encode_cookie()])
        if err or resp is None:
            print(f"  - {label:<24}: ERROR ({err})")
            continue
        ck = _extract_edns_summary(resp).get("cookie")
        if ck and ck.get("server_cookie"):
            print(f"  - {label:<24} ({ms:5.1f} ms): Server Cookie={ck['server_cookie']}")
        else:
            print(f"  - {label:<24} ({ms:5.1f} ms): <no server cookie returned>")

    # ------------------------------------------------------------------
    # 4. Live RFC 8914 Extended DNS Errors (Option 15)
    # ------------------------------------------------------------------
    print("\n[4] Live RFC 8914 Extended DNS Errors (dnssec-failed.org, DO=1)")
    for label, ip in (("Cloudflare 1.1.1.1", "1.1.1.1"), ("Google 8.8.8.8", "8.8.8.8"), ("Quad9 9.9.9.9", "9.9.9.9")):
        resp, ms, err = _safe_udp("dnssec-failed.org", QTYPE_A, ip, options=[encode_nsid()], do_bit=True)
        if err or resp is None:
            print(f"  - {label:<20}: ERROR ({err})")
            continue
        edns = _extract_edns_summary(resp)
        rcode_s = RCODE_NAMES.get(resp.header.rcode, str(resp.header.rcode))
        edes = edns.get("ede", [])
        if edes:
            ede_str = "; ".join(f"Code {e['code']} ({e['name']}): {e['text']!r}" for e in edes)
        else:
            ede_str = "<no EDE option>"
        print(f"  - {label:<20} ({ms:5.1f} ms): RCODE={rcode_s} | {ede_str}")

    # ------------------------------------------------------------------
    # 5. Geo-ECS Manipulation Demo via 8.8.8.8
    # ------------------------------------------------------------------
    print("\n[5] Geo-ECS Reflection & Steering via 8.8.8.8")
    geo_subnets = [
        ("US (8.8.8.0/24)", "8.8.8.0", 24),
        ("EU (193.0.14.0/24)", "193.0.14.0", 24),
        ("JP (202.12.27.0/24)", "202.12.27.0", 24),
    ]
    for region, subnet, prefix in geo_subnets:
        ecs_opt = encode_ecs(subnet, src_prefix=prefix)
        r_ref, ms_r, err_r = _safe_udp("o-o.myaddr.l.google.com", QTYPE_TXT, "8.8.8.8", options=[ecs_opt])
        r_geo, _, err_g = _safe_udp("www.google.com", QTYPE_A, "8.8.8.8", options=[ecs_opt])
        ref_txt = _extract_answers(r_ref) if (r_ref and not err_r) else [f"ERR: {err_r}"]
        geo_ans = _extract_answers(r_geo) if (r_geo and not err_g) else [f"ERR: {err_g}"]
        print(f"  - {region:<20} ({ms_r:5.1f} ms): myaddr={ref_txt} | www.google.com={geo_ans[:2]}")

    # ------------------------------------------------------------------
    # 6. Transparent DNS Proxy / SecurityEdge Interception Verdict
    # ------------------------------------------------------------------
    print("\n[6] Transparent DNS Proxy / Option-Stripping Verdict")
    cf_udp_nsid = nsid_results.get("Cloudflare UDP 1.1.1.1")
    cf_doh_nsid = nsid_results.get("Cloudflare DoH")
    g_udp_nsid = nsid_results.get("Google UDP 8.8.8.8")
    g_doh_nsid = nsid_results.get("Google DoH")

    signals: list[str] = []
    suspicious = False
    if opendns_ip:
        signals.append(f"Observed public IPv4 via OpenDNS UDP/53: {opendns_ip}")
    if cf_udp_nsid and cf_doh_nsid:
        signals.append(f"Cloudflare NSID survived UDP/53 ('{cf_udp_nsid}') and DoH ('{cf_doh_nsid}')")
    elif cf_doh_nsid and not cf_udp_nsid:
        suspicious = True
        signals.append(f"WARNING: Cloudflare NSID present on DoH ('{cf_doh_nsid}') but MISSING on UDP/53!")
    if g_udp_nsid and g_doh_nsid:
        signals.append(f"Google NSID survived UDP/53 ('{g_udp_nsid}') and DoH ('{g_doh_nsid}')")
    elif g_doh_nsid and not g_udp_nsid:
        suspicious = True
        signals.append(f"WARNING: Google NSID present on DoH ('{g_doh_nsid}') but MISSING on UDP/53!")
    if udp_akahelp_ns and doh_akahelp_ns:
        signals.append(f"Akamai reflection: UDP/53={udp_akahelp_ns} | DoH={doh_akahelp_ns}")

    verdict = "POSSIBLE INTERCEPTION / FILTERING" if suspicious else "CLEAN UDP/53 (No NSID stripping detected)"
    print(f"  Verdict: {verdict}")
    for sig in signals:
        print(f"    * {sig}")

    return 0


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(prog="edns-poc", description="EDNS0 Deep-Dive POC CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="Run the 5-scenario local EDNS0 attribution & SecurityEdge lab")
    sub.add_parser("probe-live", help="Run live EDNS0 reconnaissance against public resolvers")

    p_roam = sub.add_parser("roam", help="Send a custom roaming client DNS query")
    p_roam.add_argument("--server", default="127.0.0.1:5353", help="Target DNS host:port")
    p_roam.add_argument("--doh-url", default=None, help="Send via RFC 8484 DoH URL instead of UDP")
    p_roam.add_argument("--qname", default="whoami.edns.poc")
    p_roam.add_argument("--qtype", default="TXT")
    p_roam.add_argument("--user", default="alice")
    p_roam.add_argument("--org", default="acme-sec")
    p_roam.add_argument("--device", default="laptop-01")
    p_roam.add_argument("--ecs", default="203.0.113.55/24")
    p_roam.add_argument("--include-umbrella", action="store_true")
    p_roam.add_argument("--secret", default=DEFAULT_ROAMING_SECRET.decode("utf-8"))
    p_roam.add_argument("--hexdump", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "demo":
        return run_demo()
    if args.command == "probe-live":
        return run_probe_live()
    if args.command == "roam":
        return run_roam(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
