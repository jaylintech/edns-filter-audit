"""EDNS0-aware Identity, Attribution, Policy & Reflection DNS Server (UDP + DoH)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.server
import json
import socket
import threading
from typing import Any

from .dns_wire import (
    DEFAULT_ROAMING_SECRET,
    OPT_CANARY,
    OPT_COOKIE,
    OPT_ECS,
    OPT_NSID,
    OPT_ROAMING_ID,
    OPT_UMBRELLA,
    QTYPE_A,
    QTYPE_TXT,
    RCODE_FORMERR,
    RCODE_NOERROR,
    RCODE_NXDOMAIN,
    DNSHeader,
    DNSMessage,
    DNSRecord,
    EDNSOption,
    OPTRecord,
    decode_canary,
    decode_cookie,
    decode_ecs,
    decode_message,
    decode_roaming_identity,
    decode_umbrella_tlv,
    encode_a,
    encode_canary,
    encode_cookie,
    encode_ede,
    encode_message,
    encode_txt,
)

DEFAULT_POLICIES: dict[str, dict[str, Any]] = {
    "alice": {
        "blocked": {"malware.example.test": (15, "Blocked by corporate threat feed (user=alice)")},
        "allowed": {
            "social.example.test": "203.0.113.42",
            "internal.corp.test": "10.42.0.10",
        },
    },
    "bob": {
        "blocked": {
            "malware.example.test": (15, "Blocked by corporate threat feed (user=bob)"),
            "social.example.test": (17, "Blocked by per-user policy (user=bob)"),
        },
        "allowed": {
            "internal.corp.test": "10.42.0.10",
        },
    },
    "unidentified": {
        "blocked": {
            "malware.example.test": (15, "Blocked by default IP policy"),
            "internal.corp.test": (
                18,
                "Prohibited: Roaming EDNS identity missing/stripped - IP-only fallback",
            ),
        },
        "allowed": {
            "social.example.test": "198.51.100.99",
        },
    },
}


class EDNSIdentityServer:
    """Dual UDP + RFC 8484 DoH DNS server demonstrating EDNS0 user attribution & policy."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        udp_port: int = 0,
        doh_port: int = 0,
        secret: bytes = DEFAULT_ROAMING_SECRET,
        nsid: bytes = b"edns-poc-edge-01",
        policies: dict[str, dict[str, Any]] | None = None,
        verbose: bool = False,
    ) -> None:
        self.host = host
        self._requested_udp_port = udp_port
        self._requested_doh_port = doh_port
        self.secret = secret
        self.nsid = nsid
        self.policies = policies or DEFAULT_POLICIES
        self.verbose = verbose

        self.udp_port: int = 0
        self.doh_port: int = 0
        self.audit_log: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._running = False
        self._udp_sock: socket.socket | None = None
        self._udp_thread: threading.Thread | None = None
        self._http_server: http.server.ThreadingHTTPServer | None = None
        self._http_thread: threading.Thread | None = None

    @property
    def doh_url(self) -> str:
        return f"http://{self.host}:{self.doh_port}/dns-query"

    def start(self) -> None:
        if self._running:
            return
        self._running = True

        # Start UDP listener
        self._udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._udp_sock.bind((self.host, self._requested_udp_port))
        self._udp_sock.settimeout(0.25)
        self.udp_port = self._udp_sock.getsockname()[1]
        self._udp_thread = threading.Thread(target=self._serve_udp, daemon=True)
        self._udp_thread.start()

        # Start RFC 8484 HTTP/DoH listener
        parent = self

        class _DoHHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                if self.path.split("?", 1)[0] != "/dns-query":
                    self.send_error(404, "Not Found")
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                peer_ip, peer_port = self.client_address[0], self.client_address[1]
                resp_wire = parent.handle_raw_packet(body, peer_ip, peer_port, transport="DoH")
                self.send_response(200)
                self.send_header("Content-Type", "application/dns-message")
                self.send_header("Content-Length", str(len(resp_wire)))
                self.end_headers()
                self.wfile.write(resp_wire)

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._http_server = http.server.ThreadingHTTPServer((self.host, self._requested_doh_port), _DoHHandler)
        self.doh_port = self._http_server.server_address[1]
        self._http_thread = threading.Thread(target=self._http_server.serve_forever, daemon=True)
        self._http_thread.start()

    def stop(self) -> None:
        self._running = False
        if self._udp_sock is not None:
            try:
                self._udp_sock.close()
            except OSError:
                pass
            self._udp_sock = None
        if self._udp_thread is not None:
            self._udp_thread.join(timeout=1.5)
            self._udp_thread = None
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()
            self._http_server = None
        if self._http_thread is not None:
            self._http_thread.join(timeout=1.5)
            self._http_thread = None

    def __enter__(self) -> EDNSIdentityServer:
        self.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.stop()

    def _serve_udp(self) -> None:
        assert self._udp_sock is not None
        while self._running:
            try:
                data, addr = self._udp_sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                break
            resp = self.handle_raw_packet(data, addr[0], addr[1], transport="UDP")
            try:
                self._udp_sock.sendto(resp, addr)
            except OSError:
                pass

    def handle_raw_packet(self, wire: bytes, src_ip: str, src_port: int, transport: str = "UDP") -> bytes:
        try:
            req = decode_message(wire)
        except Exception:
            err = DNSMessage(
                header=DNSHeader(txid=0, qr=1, ra=1, rcode=RCODE_FORMERR),
            )
            return encode_message(err)
        resp = self.process_query(req, src_ip, src_port, transport=transport)
        return encode_message(resp)

    def process_query(self, req: DNSMessage, src_ip: str, src_port: int, transport: str = "UDP") -> DNSMessage:
        observation = self._inspect_edns(req, src_ip, src_port, transport)
        with self._lock:
            self.audit_log.append(observation)

        if self.verbose:
            print(
                f"[Server/{transport}] {observation['qname']} from {src_ip}:{src_port} "
                f"-> status={observation['attribution_status']} opts={observation['option_codes_seen']}"
            )

        resp_options: list[EDNSOption] = []
        if req.opt is not None:
            # Echo NSID (Option 3) if requested
            if observation["nsid_requested"]:
                resp_options.append(EDNSOption(code=OPT_NSID, data=self.nsid))

            # Echo COOKIE (Option 10) with deterministic 8-byte HMAC server cookie
            if observation["client_cookie"]:
                cc_bytes = bytes.fromhex(observation["client_cookie"])
                sc_bytes = hmac.new(self.secret, cc_bytes + src_ip.encode("utf-8"), hashlib.sha256).digest()[:8]
                resp_options.append(encode_cookie(cc_bytes, sc_bytes))

            # Echo ECS (Option 8) with scope_prefix = src_prefix
            if observation["ecs"] and "address" in observation["ecs"]:
                ecs_info = observation["ecs"]
                resp_options.append(
                    EDNSOption(
                        code=OPT_ECS,
                        data=self._build_ecs_scope_reply(req.opt.first_option(OPT_ECS).data),  # type: ignore[union-attr]
                    )
                )

            # Echo CANARY (Option 65002) if received
            if observation["canary_seen"] is not None:
                resp_options.append(encode_canary(observation["canary_seen"]))

        answers: list[DNSRecord] = []
        rcode = RCODE_NOERROR
        qname = observation["qname"]
        qtype = observation["qtype"]

        if qname == "whoami.edns.poc" and qtype == QTYPE_TXT:
            payload_json = json.dumps(observation, separators=(",", ":"))
            answers.append(DNSRecord(name=qname, rtype=QTYPE_TXT, rclass=1, ttl=0, rdata=encode_txt(payload_json)))
            if observation["attribution_status"] in ("ECS_ONLY_NO_USER", "NO_EDNS_IP_ONLY"):
                resp_options.append(
                    encode_ede(18, f"Attribution degraded ({observation['attribution_status']}): no verified user TLV")
                )
        else:
            user_key = self._resolve_policy_user(observation)
            policy = self.policies.get(user_key, self.policies["unidentified"])
            if qname in policy["blocked"]:
                ede_code, ede_msg = policy["blocked"][qname]
                rcode = RCODE_NXDOMAIN
                resp_options.append(encode_ede(ede_code, ede_msg))
            elif qname in policy["allowed"] and qtype == QTYPE_A:
                answers.append(
                    DNSRecord(name=qname, rtype=QTYPE_A, rclass=1, ttl=60, rdata=encode_a(policy["allowed"][qname]))
                )
                if user_key == "unidentified":
                    resp_options.append(
                        encode_ede(18, "Fallback IP-only policy applied (roaming EDNS identity missing/stripped)")
                    )
            elif qtype == QTYPE_TXT:
                summary = f"user={user_key} status={observation['attribution_status']} src={src_ip}"
                answers.append(DNSRecord(name=qname, rtype=QTYPE_TXT, rclass=1, ttl=30, rdata=encode_txt(summary)))
            else:
                answers.append(DNSRecord(name=qname, rtype=QTYPE_A, rclass=1, ttl=60, rdata=encode_a("192.0.2.10")))

        resp_opt = (
            OPTRecord(udp_payload_size=1232, do_bit=req.opt.do_bit, options=resp_options)
            if req.opt is not None
            else None
        )
        return DNSMessage(
            header=DNSHeader(
                txid=req.header.txid,
                qr=1,
                opcode=req.header.opcode,
                aa=1,
                rd=req.header.rd,
                ra=1,
                rcode=rcode,
            ),
            questions=list(req.questions),
            answers=answers,
            opt=resp_opt,
        )

    @staticmethod
    def _build_ecs_scope_reply(raw_ecs: bytes) -> bytes:
        if len(raw_ecs) < 4:
            return raw_ecs
        # Set scope_prefix equal to src_prefix
        return raw_ecs[:3] + bytes([raw_ecs[2]]) + raw_ecs[4:]

    def _resolve_policy_user(self, observation: dict[str, Any]) -> str:
        roam = observation.get("roaming_identity")
        if roam and roam.get("hmac_valid") and roam.get("fresh"):
            user = roam.get("fields", {}).get("user")
            if isinstance(user, str) and user:
                return user
        return "unidentified"

    def _inspect_edns(self, req: DNSMessage, src_ip: str, src_port: int, transport: str) -> dict[str, Any]:
        qname = req.questions[0].qname.rstrip(".").lower() if req.questions else ""
        qtype = req.questions[0].qtype if req.questions else 0

        if req.opt is None:
            return {
                "transport": transport,
                "src_ip": src_ip,
                "src_port": src_port,
                "qname": qname,
                "qtype": qtype,
                "edns_present": False,
                "udp_payload_size": None,
                "do_bit": False,
                "option_codes_seen": [],
                "ecs": None,
                "roaming_identity": None,
                "umbrella_tlv": None,
                "canary_seen": None,
                "nsid_requested": False,
                "client_cookie": None,
                "attribution_status": "NO_EDNS_IP_ONLY",
            }

        option_codes = [o.code for o in req.opt.options]
        ecs_info = None
        roaming_info = None
        umbrella_info = None
        canary_seen = None
        nsid_requested = False
        client_cookie = None

        for opt in req.opt.options:
            if opt.code == OPT_NSID:
                nsid_requested = True
            elif opt.code == OPT_ECS:
                try:
                    ecs_info = decode_ecs(opt.data)
                except ValueError:
                    ecs_info = {"error": "malformed_ecs"}
            elif opt.code == OPT_COOKIE:
                ck = decode_cookie(opt.data)
                client_cookie = ck.get("client_cookie")
            elif opt.code == OPT_ROAMING_ID:
                roaming_info = decode_roaming_identity(opt.data, secret=self.secret)
            elif opt.code == OPT_UMBRELLA:
                umbrella_info = decode_umbrella_tlv(opt.data)
            elif opt.code == OPT_CANARY:
                canary_seen = decode_canary(opt.data)

        if roaming_info is not None:
            if roaming_info.get("hmac_valid") and roaming_info.get("fresh"):
                status = "VERIFIED_USER"
            else:
                status = "INVALID_SIGNATURE"
        elif umbrella_info is not None and umbrella_info.get("valid"):
            status = "UMBRELLA_ONLY"
        elif ecs_info is not None:
            status = "ECS_ONLY_NO_USER"
        else:
            status = "EDNS_NO_IDENTITY"

        return {
            "transport": transport,
            "src_ip": src_ip,
            "src_port": src_port,
            "qname": qname,
            "qtype": qtype,
            "edns_present": True,
            "udp_payload_size": req.opt.udp_payload_size,
            "do_bit": req.opt.do_bit,
            "option_codes_seen": option_codes,
            "ecs": ecs_info,
            "roaming_identity": roaming_info,
            "umbrella_tlv": umbrella_info,
            "canary_seen": canary_seen,
            "nsid_requested": nsid_requested,
            "client_cookie": client_cookie,
            "attribution_status": status,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run standalone EDNS0 Identity & Attribution Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--udp-port", type=int, default=5353)
    parser.add_argument("--doh-port", type=int, default=8053)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    srv = EDNSIdentityServer(
        host=args.host,
        udp_port=args.udp_port,
        doh_port=args.doh_port,
        verbose=True if args.verbose else True,
    )
    srv.start()
    print(f"EDNSIdentityServer listening on UDP {args.host}:{srv.udp_port} and DoH {srv.doh_url}")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()


if __name__ == "__main__":
    main()
