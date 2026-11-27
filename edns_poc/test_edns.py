"""Unit and integration tests for the EDNS0 Deep-Dive POC."""

from __future__ import annotations

import json
import unittest

from edns_poc.dns_wire import (
    DEFAULT_ROAMING_SECRET,
    OPT_CANARY,
    OPT_COOKIE,
    OPT_ECS,
    OPT_EDE,
    OPT_NSID,
    OPT_ROAMING_ID,
    OPT_UMBRELLA,
    QTYPE_A,
    QTYPE_TXT,
    RCODE_NOERROR,
    RCODE_NXDOMAIN,
    DNSHeader,
    DNSMessage,
    DNSQuestion,
    DNSRecord,
    EDNSOption,
    OPTRecord,
    build_query,
    decode_a,
    decode_canary,
    decode_cookie,
    decode_ecs,
    decode_ede,
    decode_message,
    decode_name,
    decode_nsid,
    decode_roaming_identity,
    decode_txt,
    decode_umbrella_tlv,
    encode_a,
    encode_canary,
    encode_cookie,
    encode_ecs,
    encode_ede,
    encode_message,
    encode_name,
    encode_nsid,
    encode_roaming_identity,
    encode_txt,
    encode_umbrella_tlv,
    send_doh_dns,
    send_udp_dns,
)
from edns_poc.middlebox import MiddleboxProxy
from edns_poc.server import EDNSIdentityServer


class TestDNSWireAndEDNSOptions(unittest.TestCase):
    def test_name_compression_pointer_roundtrip(self) -> None:
        # Construct packet manually with compressed pointer at offset 20 pointing to offset 12
        header = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        qname = encode_name("sub.example.com")
        question = qname + b"\x00\x01\x00\x01"
        # Answer uses pointer 0xC00C pointing to offset 12
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + encode_a("93.184.216.34")
        pkt = header + question + answer

        decoded = decode_message(pkt)
        self.assertEqual(decoded.questions[0].qname, "sub.example.com")
        self.assertEqual(decoded.answers[0].name, "sub.example.com")
        self.assertEqual(decode_a(decoded.answers[0].rdata), "93.184.216.34")

    def test_compression_loop_protection(self) -> None:
        # Pointer pointing to itself at offset 0
        with self.assertRaises(ValueError):
            decode_name(b"\xc0\x00", 0)

    def test_ecs_ipv4_and_ipv6_masking(self) -> None:
        opt4 = encode_ecs("203.0.113.199", src_prefix=24)
        dec4 = decode_ecs(opt4.data)
        self.assertEqual(dec4["ip_version"], 4)
        self.assertEqual(dec4["subnet"], "203.0.113.0/24")
        self.assertEqual(len(opt4.data), 4 + 3)

        opt6 = encode_ecs("2001:db8:abcd:1234::1", src_prefix=56)
        dec6 = decode_ecs(opt6.data)
        self.assertEqual(dec6["ip_version"], 6)
        self.assertEqual(dec6["subnet"], "2001:db8:abcd:1200::/56")
        self.assertEqual(len(opt6.data), 4 + 7)

    def test_all_edns_options_roundtrip(self) -> None:
        cc = b"\x01\x02\x03\x04\x05\x06\x07\x08"
        sc = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11"
        opts = [
            encode_nsid(b"iad-edge-09"),
            encode_ecs("198.51.100.77", src_prefix=24, scope_prefix=24),
            encode_cookie(cc, sc),
            encode_ede(17, "Filtered by policy"),
            encode_umbrella_tlv(8472910, "0102030405060708", local_ip="10.0.0.5", user_id=42),
            encode_roaming_identity({"org": "acme", "user": "alice", "device": "dev1"}, DEFAULT_ROAMING_SECRET),
            encode_canary("canary-xyz"),
        ]
        msg = build_query("whoami.edns.poc", qtype=QTYPE_TXT, do_bit=True, options=opts)
        wire = encode_message(msg)
        parsed = decode_message(wire)

        self.assertIsNotNone(parsed.opt)
        assert parsed.opt is not None
        self.assertTrue(parsed.opt.do_bit)
        self.assertEqual(len(parsed.opt.options), len(opts))

        self.assertEqual(decode_nsid(parsed.opt.first_option(OPT_NSID).data)["text"], "iad-edge-09")  # type: ignore[union-attr]
        self.assertEqual(decode_ecs(parsed.opt.first_option(OPT_ECS).data)["subnet"], "198.51.100.0/24")  # type: ignore[union-attr]
        self.assertEqual(decode_cookie(parsed.opt.first_option(OPT_COOKIE).data)["server_cookie"], sc.hex())  # type: ignore[union-attr]
        self.assertEqual(decode_ede(parsed.opt.first_option(OPT_EDE).data)["code"], 17)  # type: ignore[union-attr]

        umb = decode_umbrella_tlv(parsed.opt.first_option(OPT_UMBRELLA).data)  # type: ignore[union-attr]
        self.assertTrue(umb["valid"])
        self.assertEqual(umb["org_id"], 8472910)
        self.assertEqual(umb["local_ip"], "10.0.0.5")
        self.assertEqual(umb["user_id"], 42)

        roam = decode_roaming_identity(parsed.opt.first_option(OPT_ROAMING_ID).data, secret=DEFAULT_ROAMING_SECRET)  # type: ignore[union-attr]
        self.assertTrue(roam["hmac_valid"])
        self.assertTrue(roam["fresh"])
        self.assertEqual(roam["fields"]["user"], "alice")

        self.assertEqual(decode_canary(parsed.opt.first_option(OPT_CANARY).data), "canary-xyz")  # type: ignore[union-attr]

    def test_roaming_hmac_tamper_detection(self) -> None:
        opt = encode_roaming_identity({"org": "acme", "user": "alice"}, DEFAULT_ROAMING_SECRET)
        tampered = bytearray(opt.data)
        tampered[6] ^= 0x01  # Flip 1 bit in JSON payload
        res = decode_roaming_identity(bytes(tampered), secret=DEFAULT_ROAMING_SECRET)
        self.assertFalse(res["hmac_valid"])

    def test_txt_multi_chunk_roundtrip(self) -> None:
        long_text = "x" * 600
        encoded = encode_txt(long_text)
        self.assertEqual(decode_txt(encoded), long_text)


class TestServerMiddleboxAndDoHIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.server = EDNSIdentityServer(verbose=False)
        self.server.start()

    def tearDown(self) -> None:
        self.server.stop()

    def _make_opts(self, user: str = "alice", canary: str = "c-123") -> list[EDNSOption]:
        return [
            encode_nsid(),
            encode_cookie(),
            encode_ecs("203.0.113.10", 24),
            encode_umbrella_tlv(12345, "aabbccddeeff0011", local_ip="192.168.1.50", user_id=7),
            encode_roaming_identity({"org": "acme", "user": user, "device": "dev-1"}, DEFAULT_ROAMING_SECRET),
            encode_canary(canary),
        ]

    def test_direct_udp_attribution_and_per_user_policy(self) -> None:
        q = build_query("whoami.edns.poc", qtype=QTYPE_TXT, options=self._make_opts("alice", "c-direct"))
        resp, _ = send_udp_dns(q, "127.0.0.1", self.server.udp_port)
        obs = json.loads(decode_txt(resp.answers[0].rdata))
        self.assertEqual(obs["attribution_status"], "VERIFIED_USER")
        self.assertEqual(obs["roaming_identity"]["fields"]["user"], "alice")
        self.assertEqual(decode_canary(resp.opt.first_option(OPT_CANARY).data), "c-direct")  # type: ignore[union-attr]

        # Alice allowed vs Bob blocked on social.example.test
        qa = build_query("social.example.test", qtype=QTYPE_A, options=self._make_opts("alice"))
        ra, _ = send_udp_dns(qa, "127.0.0.1", self.server.udp_port)
        self.assertEqual(ra.header.rcode, RCODE_NOERROR)
        self.assertEqual(decode_a(ra.answers[0].rdata), "203.0.113.42")

        qb = build_query("social.example.test", qtype=QTYPE_A, options=self._make_opts("bob"))
        rb, _ = send_udp_dns(qb, "127.0.0.1", self.server.udp_port)
        self.assertEqual(rb.header.rcode, RCODE_NXDOMAIN)
        ede = decode_ede(rb.opt.first_option(OPT_EDE).data)  # type: ignore[union-attr]
        self.assertEqual(ede["code"], 17)

    def test_middlebox_modes(self) -> None:
        opts = self._make_opts("alice", "c-mb")
        q = build_query("whoami.edns.poc", qtype=QTYPE_TXT, options=opts)

        # passthrough
        with MiddleboxProxy("127.0.0.1", self.server.udp_port, mode="passthrough") as proxy:
            resp, _ = send_udp_dns(q, "127.0.0.1", proxy.listen_port)
            obs = json.loads(decode_txt(resp.answers[0].rdata))
            self.assertEqual(obs["attribution_status"], "VERIFIED_USER")

        # strip-private
        with MiddleboxProxy("127.0.0.1", self.server.udp_port, mode="strip-private") as proxy:
            resp, _ = send_udp_dns(q, "127.0.0.1", proxy.listen_port)
            obs = json.loads(decode_txt(resp.answers[0].rdata))
            self.assertEqual(obs["attribution_status"], "ECS_ONLY_NO_USER")
            self.assertNotIn(OPT_ROAMING_ID, obs["option_codes_seen"])
            self.assertNotIn(OPT_UMBRELLA, obs["option_codes_seen"])
            self.assertIn(OPT_ECS, obs["option_codes_seen"])

        # security-edge
        with MiddleboxProxy("127.0.0.1", self.server.udp_port, mode="security-edge") as proxy:
            resp, _ = send_udp_dns(q, "127.0.0.1", proxy.listen_port)
            obs = json.loads(decode_txt(resp.answers[0].rdata))
            self.assertEqual(obs["attribution_status"], "ECS_ONLY_NO_USER")
            self.assertEqual(obs["option_codes_seen"], [OPT_ECS])
            self.assertIsNone(resp.opt.first_option(OPT_NSID))  # type: ignore[union-attr]

        # strip-ecs
        with MiddleboxProxy("127.0.0.1", self.server.udp_port, mode="strip-ecs") as proxy:
            resp, _ = send_udp_dns(q, "127.0.0.1", proxy.listen_port)
            obs = json.loads(decode_txt(resp.answers[0].rdata))
            self.assertIsNone(obs["ecs"])
            self.assertEqual(obs["attribution_status"], "VERIFIED_USER")

        # strip-all-edns
        with MiddleboxProxy("127.0.0.1", self.server.udp_port, mode="strip-all-edns") as proxy:
            resp, _ = send_udp_dns(q, "127.0.0.1", proxy.listen_port)
            obs = json.loads(decode_txt(resp.answers[0].rdata))
            self.assertFalse(obs["edns_present"])
            self.assertEqual(obs["attribution_status"], "NO_EDNS_IP_ONLY")
            self.assertIsNone(resp.opt)

        # rewrite-ecs
        with MiddleboxProxy(
            "127.0.0.1",
            self.server.udp_port,
            mode="rewrite-ecs",
            rewrite_ecs_subnet="198.51.100.0",
            rewrite_ecs_prefix=24,
        ) as proxy:
            resp, _ = send_udp_dns(q, "127.0.0.1", proxy.listen_port)
            obs = json.loads(decode_txt(resp.answers[0].rdata))
            self.assertEqual(obs["ecs"]["subnet"], "198.51.100.0/24")

    def test_doh_roundtrip_preserves_custom_edns(self) -> None:
        q = build_query("whoami.edns.poc", qtype=QTYPE_TXT, options=self._make_opts("alice", "c-doh"))
        resp, _ = send_doh_dns(q, self.server.doh_url)
        obs = json.loads(decode_txt(resp.answers[0].rdata))
        self.assertEqual(obs["transport"], "DoH")
        self.assertEqual(obs["attribution_status"], "VERIFIED_USER")
        self.assertEqual(decode_canary(resp.opt.first_option(OPT_CANARY).data), "c-doh")  # type: ignore[union-attr]


if __name__ == "__main__":
    unittest.main()
