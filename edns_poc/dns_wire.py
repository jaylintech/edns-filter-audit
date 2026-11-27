"""Pure-stdlib RFC 1035 / RFC 6891 DNS & EDNS0 binary wire codec and transports."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import os
import socket
import ssl
import struct
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any

# DNS Record / Query Types
QTYPE_A = 1
QTYPE_NS = 2
QTYPE_CNAME = 5
QTYPE_TXT = 16
QTYPE_AAAA = 28
QTYPE_OPT = 41
QTYPE_ANY = 255

QTYPE_NAMES = {
    QTYPE_A: "A",
    QTYPE_NS: "NS",
    QTYPE_CNAME: "CNAME",
    QTYPE_TXT: "TXT",
    QTYPE_AAAA: "AAAA",
    QTYPE_OPT: "OPT",
    QTYPE_ANY: "ANY",
}

QTYPE_BY_NAME = {name: code for code, name in QTYPE_NAMES.items()}

# DNS Response Codes
RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4
RCODE_REFUSED = 5

RCODE_NAMES = {
    RCODE_NOERROR: "NOERROR",
    RCODE_FORMERR: "FORMERR",
    RCODE_SERVFAIL: "SERVFAIL",
    RCODE_NXDOMAIN: "NXDOMAIN",
    RCODE_NOTIMP: "NOTIMP",
    RCODE_REFUSED: "REFUSED",
}

# EDNS0 Option Codes (RFC 6891 & Extensions)
OPT_NSID = 3             # RFC 5001: Name Server Identifier
OPT_ECS = 8              # RFC 7871: EDNS Client Subnet
OPT_COOKIE = 10          # RFC 7873: DNS Cookies
OPT_TCP_KEEPALIVE = 11   # RFC 7828: edns-tcp-keepalive
OPT_PADDING = 12         # RFC 7830: Padding
OPT_EDE = 15             # RFC 8914: Extended DNS Errors
OPT_UMBRELLA = 26946     # 0x6942: Cisco Umbrella / OpenDNS Roaming Client TLV
OPT_ROAMING_ID = 65001   # Private-use (65001-65534): Signed Roaming Identity TLV
OPT_CANARY = 65002       # Private-use: Bidirectional Option Strip Canary

OPT_NAMES = {
    OPT_NSID: "NSID",
    OPT_ECS: "ECS",
    OPT_COOKIE: "COOKIE",
    OPT_TCP_KEEPALIVE: "TCP_KEEPALIVE",
    OPT_PADDING: "PADDING",
    OPT_EDE: "EDE",
    OPT_UMBRELLA: "UMBRELLA_0x6942",
    OPT_ROAMING_ID: "ROAMING_ID",
    OPT_CANARY: "CANARY",
}

# RFC 8914 Extended DNS Error Codes (0-29)
EDE_CODES = {
    0: "Other Error",
    1: "Unsupported DNSKEY Algorithm",
    2: "Unsupported DS Digest Type",
    3: "Stale Answer",
    4: "Forged Answer",
    5: "DNSSEC Indeterminate",
    6: "DNSSEC Bogus",
    7: "Signature Expired",
    8: "Signature Not Yet Valid",
    9: "DNSKEY Missing",
    10: "RRSIGs Missing",
    11: "No Zone Key Bit Set",
    12: "NSEC Missing",
    13: "Cached Error",
    14: "Not Ready",
    15: "Blocked",
    16: "Censored",
    17: "Filtered",
    18: "Prohibited",
    19: "Stale NXDomain Answer",
    20: "Not Authoritative",
    21: "Not Supported",
    22: "No Reachable Authority",
    23: "Network Error",
    24: "Invalid Data",
    25: "Signature Expired before Valid",
    26: "Too Early",
    27: "Unsupported NSEC3 Iterations Value",
    28: "Unable to conform to policy",
    29: "Synthesized",
}

DEFAULT_ROAMING_SECRET = b"edns-poc-shared-secret-2026"
UMBRELLA_MAGIC = b"ODNS"


@dataclass
class DNSHeader:
    """12-byte RFC 1035 DNS header."""

    txid: int
    qr: int = 0
    opcode: int = 0
    aa: int = 0
    tc: int = 0
    rd: int = 1
    ra: int = 0
    z: int = 0
    ad: int = 0
    cd: int = 0
    rcode: int = 0
    qdcount: int = 0
    ancount: int = 0
    nscount: int = 0
    arcount: int = 0

    def pack_flags(self) -> int:
        return (
            ((self.qr & 0x1) << 15)
            | ((self.opcode & 0xF) << 11)
            | ((self.aa & 0x1) << 10)
            | ((self.tc & 0x1) << 9)
            | ((self.rd & 0x1) << 8)
            | ((self.ra & 0x1) << 7)
            | ((self.z & 0x1) << 6)
            | ((self.ad & 0x1) << 5)
            | ((self.cd & 0x1) << 4)
            | (self.rcode & 0xF)
        )

    @classmethod
    def from_flags(
        cls,
        txid: int,
        flags: int,
        qdcount: int = 0,
        ancount: int = 0,
        nscount: int = 0,
        arcount: int = 0,
    ) -> DNSHeader:
        return cls(
            txid=txid,
            qr=(flags >> 15) & 0x1,
            opcode=(flags >> 11) & 0xF,
            aa=(flags >> 10) & 0x1,
            tc=(flags >> 9) & 0x1,
            rd=(flags >> 8) & 0x1,
            ra=(flags >> 7) & 0x1,
            z=(flags >> 6) & 0x1,
            ad=(flags >> 5) & 0x1,
            cd=(flags >> 4) & 0x1,
            rcode=flags & 0xF,
            qdcount=qdcount,
            ancount=ancount,
            nscount=nscount,
            arcount=arcount,
        )


@dataclass
class DNSQuestion:
    """DNS Question section entry."""

    qname: str
    qtype: int = QTYPE_A
    qclass: int = 1  # IN


@dataclass
class DNSRecord:
    """Standard DNS Resource Record."""

    name: str
    rtype: int
    rclass: int = 1
    ttl: int = 60
    rdata: bytes = b""


@dataclass
class EDNSOption:
    """Single EDNS0 Option TLV inside an OPT pseudo-RR."""

    code: int
    data: bytes = b""


@dataclass
class OPTRecord:
    """RFC 6891 EDNS0 OPT pseudo-RR (TYPE=41)."""

    udp_payload_size: int = 1232
    ext_rcode: int = 0
    version: int = 0
    do_bit: bool = False
    flags: int = 0
    options: list[EDNSOption] = field(default_factory=list)

    def get_options(self, code: int) -> list[EDNSOption]:
        return [opt for opt in self.options if opt.code == code]

    def first_option(self, code: int) -> EDNSOption | None:
        for opt in self.options:
            if opt.code == code:
                return opt
        return None


@dataclass
class DNSMessage:
    """Complete DNS packet model including optional EDNS0 OPT record."""

    header: DNSHeader
    questions: list[DNSQuestion] = field(default_factory=list)
    answers: list[DNSRecord] = field(default_factory=list)
    authorities: list[DNSRecord] = field(default_factory=list)
    additionals: list[DNSRecord] = field(default_factory=list)
    opt: OPTRecord | None = None


def encode_name(name: str) -> bytes:
    """Encode a domain name into RFC 1035 wire labels."""
    clean = name.strip(".")
    if not clean:
        return b"\x00"
    parts: list[bytes] = []
    for label in clean.split("."):
        encoded = label.encode("ascii")
        if len(encoded) > 63:
            raise ValueError(f"DNS label exceeds 63 bytes: {label}")
        parts.append(bytes([len(encoded)]) + encoded)
    parts.append(b"\x00")
    return b"".join(parts)


def decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode an RFC 1035 domain name, supporting compression pointers."""
    labels: list[str] = []
    cur = offset
    next_offset: int | None = None
    jumps = 0
    max_jumps = 32
    total_len = len(data)

    while True:
        if cur >= total_len:
            raise ValueError("Truncated DNS name")
        length = data[cur]
        if length == 0:
            if next_offset is None:
                next_offset = cur + 1
            break
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= total_len:
                raise ValueError("Truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | data[cur + 1]
            if ptr >= total_len:
                raise ValueError(f"Out-of-bounds DNS compression pointer: {ptr}")
            if next_offset is None:
                next_offset = cur + 2
            cur = ptr
            jumps += 1
            if jumps > max_jumps:
                raise ValueError("DNS compression pointer loop detected")
            continue
        if (length & 0xC0) != 0:
            raise ValueError(f"Invalid DNS label prefix byte: 0x{length:02x}")
        cur += 1
        if cur + length > total_len:
            raise ValueError("Truncated DNS label")
        labels.append(data[cur : cur + length].decode("ascii", errors="replace"))
        cur += length

    return (".".join(labels) if labels else "."), (next_offset if next_offset is not None else cur + 1)


def _encode_opt_record(opt: OPTRecord) -> bytes:
    """Serialize an RFC 6891 OPT pseudo-RR (NAME=root, TYPE=41)."""
    flags = opt.flags & 0x7FFF
    if opt.do_bit:
        flags |= 0x8000
    ttl = ((opt.ext_rcode & 0xFF) << 24) | ((opt.version & 0xFF) << 16) | (flags & 0xFFFF)
    rdata = b"".join(struct.pack("!HH", o.code, len(o.data)) + o.data for o in opt.options)
    return b"\x00" + struct.pack("!HHIH", QTYPE_OPT, opt.udp_payload_size & 0xFFFF, ttl, len(rdata)) + rdata


def _decode_opt_record(rclass: int, ttl: int, rdata: bytes) -> OPTRecord:
    """Parse an RFC 6891 OPT pseudo-RR into an OPTRecord."""
    ext_rcode = (ttl >> 24) & 0xFF
    version = (ttl >> 16) & 0xFF
    raw_flags = ttl & 0xFFFF
    do_bit = bool(raw_flags & 0x8000)
    options: list[EDNSOption] = []
    pos = 0
    while pos + 4 <= len(rdata):
        code, length = struct.unpack("!HH", rdata[pos : pos + 4])
        pos += 4
        if pos + length > len(rdata):
            raise ValueError("Truncated EDNS0 option payload")
        options.append(EDNSOption(code=code, data=rdata[pos : pos + length]))
        pos += length
    if pos != len(rdata):
        raise ValueError("Trailing bytes in OPT RDATA")
    return OPTRecord(
        udp_payload_size=rclass,
        ext_rcode=ext_rcode,
        version=version,
        do_bit=do_bit,
        flags=raw_flags & 0x7FFF,
        options=options,
    )


def encode_message(msg: DNSMessage) -> bytes:
    """Encode a DNSMessage into RFC 1035/6891 wire bytes."""
    qdcount = len(msg.questions)
    ancount = len(msg.answers)
    nscount = len(msg.authorities)
    arcount = len(msg.additionals) + (1 if msg.opt is not None else 0)

    header_bytes = struct.pack(
        "!HHHHHH",
        msg.header.txid & 0xFFFF,
        msg.header.pack_flags(),
        qdcount,
        ancount,
        nscount,
        arcount,
    )
    chunks = [header_bytes]

    for q in msg.questions:
        chunks.append(encode_name(q.qname) + struct.pack("!HH", q.qtype & 0xFFFF, q.qclass & 0xFFFF))

    for section in (msg.answers, msg.authorities, msg.additionals):
        for rr in section:
            chunks.append(
                encode_name(rr.name)
                + struct.pack("!HHIH", rr.rtype & 0xFFFF, rr.rclass & 0xFFFF, rr.ttl & 0xFFFFFFFF, len(rr.rdata))
                + rr.rdata
            )

    if msg.opt is not None:
        chunks.append(_encode_opt_record(msg.opt))

    return b"".join(chunks)


def decode_message(data: bytes) -> DNSMessage:
    """Decode RFC 1035/6891 wire bytes into a DNSMessage."""
    if len(data) < 12:
        raise ValueError("DNS packet shorter than 12-byte header")

    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    header = DNSHeader.from_flags(txid, flags, qdcount, ancount, nscount, arcount)
    pos = 12

    questions: list[DNSQuestion] = []
    for _ in range(qdcount):
        qname, pos = decode_name(data, pos)
        if pos + 4 > len(data):
            raise ValueError("Truncated DNS question")
        qtype, qclass = struct.unpack("!HH", data[pos : pos + 4])
        pos += 4
        questions.append(DNSQuestion(qname=qname, qtype=qtype, qclass=qclass))

    def _read_rrs(count: int) -> list[DNSRecord]:
        nonlocal pos
        items: list[DNSRecord] = []
        for _ in range(count):
            name, pos = decode_name(data, pos)
            if pos + 10 > len(data):
                raise ValueError("Truncated DNS RR header")
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[pos : pos + 10])
            pos += 10
            if pos + rdlen > len(data):
                raise ValueError("Truncated DNS RR RDATA")
            rdata = data[pos : pos + rdlen]
            pos += rdlen
            items.append(DNSRecord(name=name, rtype=rtype, rclass=rclass, ttl=ttl, rdata=rdata))
        return items

    answers = _read_rrs(ancount)
    authorities = _read_rrs(nscount)
    raw_additionals = _read_rrs(arcount)

    additionals: list[DNSRecord] = []
    opt: OPTRecord | None = None
    for rr in raw_additionals:
        if rr.rtype == QTYPE_OPT and opt is None:
            opt = _decode_opt_record(rr.rclass, rr.ttl, rr.rdata)
        else:
            additionals.append(rr)

    return DNSMessage(
        header=header,
        questions=questions,
        answers=answers,
        authorities=authorities,
        additionals=additionals,
        opt=opt,
    )


# ---------------------------------------------------------------------------
# Record RDATA helpers
# ---------------------------------------------------------------------------

def encode_a(ip_str: str) -> bytes:
    return ipaddress.IPv4Address(ip_str).packed


def decode_a(rdata: bytes) -> str:
    return str(ipaddress.IPv4Address(rdata))


def encode_aaaa(ip_str: str) -> bytes:
    return ipaddress.IPv6Address(ip_str).packed


def decode_aaaa(rdata: bytes) -> str:
    return str(ipaddress.IPv6Address(rdata))


def encode_txt(text: str) -> bytes:
    """Encode TXT RDATA as one or more <=255-byte length-prefixed character-strings."""
    raw = text.encode("utf-8")
    if not raw:
        return b"\x00"
    chunks = [raw[i : i + 255] for i in range(0, len(raw), 255)]
    return b"".join(bytes([len(c)]) + c for c in chunks)


def decode_txt(rdata: bytes) -> str:
    """Decode TXT RDATA character-strings into a single UTF-8 string."""
    parts: list[bytes] = []
    pos = 0
    while pos < len(rdata):
        slen = rdata[pos]
        pos += 1
        if pos + slen > len(rdata):
            raise ValueError("Truncated TXT RDATA")
        parts.append(rdata[pos : pos + slen])
        pos += slen
    return b"".join(parts).decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# EDNS0 Option Encoders & Decoders
# ---------------------------------------------------------------------------

def encode_ecs(ip_str: str, src_prefix: int | None = None, scope_prefix: int = 0) -> EDNSOption:
    """Encode RFC 7871 EDNS Client Subnet (Option 8) with host bits masked."""
    addr = ipaddress.ip_address(ip_str)
    if addr.version == 4:
        family = 1
        max_bits = 32
        prefix = 24 if src_prefix is None else src_prefix
    else:
        family = 2
        max_bits = 128
        prefix = 56 if src_prefix is None else src_prefix

    if not (0 <= prefix <= max_bits):
        raise ValueError(f"Invalid prefix /{prefix} for IPv{addr.version}")

    # Mask trailing host bits per RFC 7871 Section 6
    network = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
    packed = network.network_address.packed
    num_bytes = math.ceil(prefix / 8)
    truncated = bytearray(packed[:num_bytes])
    if num_bytes > 0 and (prefix % 8) != 0:
        keep_bits = prefix % 8
        mask = (0xFF << (8 - keep_bits)) & 0xFF
        truncated[-1] &= mask

    payload = struct.pack("!HBB", family, prefix, scope_prefix) + bytes(truncated)
    return EDNSOption(code=OPT_ECS, data=payload)


def decode_ecs(data: bytes) -> dict[str, Any]:
    """Decode RFC 7871 EDNS Client Subnet (Option 8)."""
    if len(data) < 4:
        raise ValueError("ECS option shorter than 4 bytes")
    family, src_prefix, scope_prefix = struct.unpack("!HBB", data[:4])
    addr_bytes = data[4:]
    if family == 1:
        total_len = 4
        cls = ipaddress.IPv4Address
    elif family == 2:
        total_len = 16
        cls = ipaddress.IPv6Address
    else:
        return {
            "family": family,
            "src_prefix": src_prefix,
            "scope_prefix": scope_prefix,
            "raw_hex": addr_bytes.hex(),
        }
    padded = addr_bytes + b"\x00" * max(0, total_len - len(addr_bytes))
    ip_obj = cls(padded[:total_len])
    return {
        "family": family,
        "ip_version": 4 if family == 1 else 6,
        "subnet": f"{ip_obj}/{src_prefix}",
        "address": str(ip_obj),
        "src_prefix": src_prefix,
        "scope_prefix": scope_prefix,
    }


def encode_nsid(data: bytes = b"") -> EDNSOption:
    """Encode RFC 5001 NSID (Option 3). Empty in queries; server identifier in responses."""
    return EDNSOption(code=OPT_NSID, data=data)


def decode_nsid(data: bytes) -> dict[str, Any]:
    """Decode RFC 5001 NSID (Option 3)."""
    text = data.decode("utf-8", errors="replace")
    printable = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in text)
    return {"hex": data.hex(), "text": printable, "length": len(data)}


def encode_cookie(client_cookie: bytes | None = None, server_cookie: bytes = b"") -> EDNSOption:
    """Encode RFC 7873 DNS Cookie (Option 10): 8-byte client cookie + 0 or 8-32B server cookie."""
    cc = os.urandom(8) if client_cookie is None else client_cookie
    if len(cc) != 8:
        raise ValueError("Client cookie must be exactly 8 bytes")
    if server_cookie and not (8 <= len(server_cookie) <= 32):
        raise ValueError("Server cookie must be 8-32 bytes")
    return EDNSOption(code=OPT_COOKIE, data=cc + server_cookie)


def decode_cookie(data: bytes) -> dict[str, Any]:
    """Decode RFC 7873 DNS Cookie (Option 10)."""
    if len(data) < 8:
        return {"raw_hex": data.hex(), "valid": False}
    cc = data[:8]
    sc = data[8:]
    return {
        "client_cookie": cc.hex(),
        "server_cookie": sc.hex() if sc else None,
        "valid": len(sc) == 0 or (8 <= len(sc) <= 32),
    }


def encode_ede(code: int, text: str = "") -> EDNSOption:
    """Encode RFC 8914 Extended DNS Error (Option 15)."""
    return EDNSOption(code=OPT_EDE, data=struct.pack("!H", code & 0xFFFF) + text.encode("utf-8"))


def decode_ede(data: bytes) -> dict[str, Any]:
    """Decode RFC 8914 Extended DNS Error (Option 15)."""
    if len(data) < 2:
        raise ValueError("EDE option shorter than 2 bytes")
    info_code = struct.unpack("!H", data[:2])[0]
    extra_text = data[2:].decode("utf-8", errors="replace")
    return {
        "code": info_code,
        "name": EDE_CODES.get(info_code, f"Unassigned({info_code})"),
        "text": extra_text,
    }


def encode_umbrella_tlv(
    org_id: int,
    device_id_hex: str,
    local_ip: str | None = None,
    user_id: int | None = None,
) -> EDNSOption:
    """Encode an educational model of Cisco Umbrella / OpenDNS 0x6942 (26946) ODNS TLV.

    Wire layout modeled for educational inspection:
      [4B Magic 'ODNS'][2B Version=0][2B Flags=0]
      followed by sub-TLVs using 2-byte tag + fixed-width tag value:
        0x0004: 4-byte OrgID
        0x0008: 4-byte Local IPv4
        0x0010: 8-byte DeviceID
        0x0020: 4-byte User/Asset ID
    """
    dev_bytes = bytes.fromhex(device_id_hex.replace("-", "").replace(":", ""))
    if len(dev_bytes) != 8:
        raise ValueError("device_id_hex must decode to exactly 8 bytes (16 hex chars)")

    parts = [UMBRELLA_MAGIC, struct.pack("!HH", 0, 0)]
    parts.append(struct.pack("!HI", 0x0004, org_id & 0xFFFFFFFF))
    if local_ip:
        parts.append(struct.pack("!H", 0x0008) + ipaddress.IPv4Address(local_ip).packed)
    parts.append(struct.pack("!H", 0x0010) + dev_bytes)
    if user_id is not None:
        parts.append(struct.pack("!HI", 0x0020, user_id & 0xFFFFFFFF))
    return EDNSOption(code=OPT_UMBRELLA, data=b"".join(parts))


def decode_umbrella_tlv(data: bytes) -> dict[str, Any]:
    """Decode the modeled Cisco Umbrella / OpenDNS 0x6942 ODNS TLV."""
    if len(data) < 8 or data[:4] != UMBRELLA_MAGIC:
        return {"valid": False, "raw_hex": data.hex()}

    version, flags = struct.unpack("!HH", data[4:8])
    result: dict[str, Any] = {"valid": True, "magic": "ODNS", "version": version, "flags": flags}
    pos = 8
    tag_lengths = {0x0004: 4, 0x0008: 4, 0x0010: 8, 0x0020: 4}

    while pos + 2 <= len(data):
        tag = struct.unpack("!H", data[pos : pos + 2])[0]
        pos += 2
        vlen = tag_lengths.get(tag)
        if vlen is None or pos + vlen > len(data):
            result["trailing_hex"] = data[pos:].hex()
            break
        val = data[pos : pos + vlen]
        pos += vlen
        if tag == 0x0004:
            result["org_id"] = struct.unpack("!I", val)[0]
        elif tag == 0x0008:
            result["local_ip"] = str(ipaddress.IPv4Address(val))
        elif tag == 0x0010:
            result["device_id"] = val.hex()
        elif tag == 0x0020:
            result["user_id"] = struct.unpack("!I", val)[0]

    return result


def encode_roaming_identity(payload: dict[str, Any], secret: bytes) -> EDNSOption:
    """Encode custom Private/Experimental Option 65001 with HMAC-SHA256 authentication.

    Wire format:
      [1B version=1][1B flags=0][2B json_len][json_bytes][16B hmac_sha256[:16]]
    """
    enriched = dict(payload)
    enriched.setdefault("ts", int(time.time()))
    json_bytes = json.dumps(enriched, separators=(",", ":"), sort_keys=True).encode("utf-8")
    header = struct.pack("!BBH", 1, 0, len(json_bytes))
    body = header + json_bytes
    mac = hmac.new(secret, body, hashlib.sha256).digest()[:16]
    return EDNSOption(code=OPT_ROAMING_ID, data=body + mac)


def decode_roaming_identity(
    data: bytes,
    secret: bytes | None = None,
    max_age_sec: int = 300,
) -> dict[str, Any]:
    """Decode and optionally HMAC-verify Option 65001 Roaming Identity."""
    if len(data) < 20:
        return {"valid_format": False, "hmac_valid": False, "fresh": False}

    version, flags, json_len = struct.unpack("!BBH", data[:4])
    expected_total = 4 + json_len + 16
    if len(data) != expected_total:
        return {"valid_format": False, "hmac_valid": False, "fresh": False}

    body = data[: 4 + json_len]
    tag = data[4 + json_len :]
    try:
        fields = json.loads(data[4 : 4 + json_len].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"valid_format": False, "hmac_valid": False, "fresh": False}

    hmac_valid: bool | None = None
    if secret is not None:
        expected_mac = hmac.new(secret, body, hashlib.sha256).digest()[:16]
        hmac_valid = hmac.compare_digest(tag, expected_mac)

    ts = fields.get("ts")
    now = int(time.time())
    fresh = isinstance(ts, (int, float)) and abs(now - int(ts)) <= max_age_sec

    return {
        "valid_format": True,
        "version": version,
        "flags": flags,
        "fields": fields,
        "hmac_valid": hmac_valid,
        "fresh": fresh,
        "tag_hex": tag.hex(),
    }


def encode_canary(token: str) -> EDNSOption:
    """Encode Option 65002 bidirectional strip-detection canary token."""
    return EDNSOption(code=OPT_CANARY, data=token.encode("utf-8"))


def decode_canary(data: bytes) -> str:
    """Decode Option 65002 strip-detection canary token."""
    return data.decode("utf-8", errors="replace")


def format_opt_hexdump(opt: OPTRecord) -> str:
    """Return a readable annotated breakdown and hexdump of an OPTRecord."""
    raw = _encode_opt_record(opt)
    lines = [
        f"OPT Pseudo-RR ({len(raw)} bytes) | UDP Payload={opt.udp_payload_size} | "
        f"DO={int(opt.do_bit)} | ExtRCODE={opt.ext_rcode} | Version={opt.version} | Options={len(opt.options)}"
    ]
    for o in opt.options:
        name = OPT_NAMES.get(o.code, f"OPT_{o.code}")
        preview = o.data[:24].hex() + ("..." if len(o.data) > 24 else "")
        lines.append(f"  - Code {o.code:>5} ({name:<14}) | Len={len(o.data):>3}B | Hex={preview}")
    hex_str = " ".join(f"{b:02x}" for b in raw)
    lines.append(f"  Raw OPT Wire: {hex_str}")
    return "\n".join(lines)


def build_query(
    qname: str,
    qtype: int = QTYPE_A,
    txid: int | None = None,
    rd: int = 1,
    do_bit: bool = False,
    udp_payload_size: int = 1232,
    options: list[EDNSOption] | None = None,
    use_edns: bool = True,
) -> DNSMessage:
    """Build a standard DNS query message with optional EDNS0 OPT pseudo-RR."""
    if txid is None:
        txid = int.from_bytes(os.urandom(2), "big")
    opt = (
        OPTRecord(udp_payload_size=udp_payload_size, do_bit=do_bit, options=list(options or []))
        if use_edns
        else None
    )
    return DNSMessage(
        header=DNSHeader(txid=txid, qr=0, rd=rd),
        questions=[DNSQuestion(qname=qname, qtype=qtype, qclass=1)],
        opt=opt,
    )


# ---------------------------------------------------------------------------
# Transports: UDP, TCP, RFC 8484 DoH
# ---------------------------------------------------------------------------

def send_udp_dns(msg: DNSMessage, server: str, port: int = 53, timeout: float = 3.0) -> tuple[DNSMessage, float]:
    """Send a DNS query over UDP and return (decoded_response, elapsed_ms)."""
    wire = encode_message(msg)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    start = time.perf_counter()
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(wire, (server, port))
        resp_wire, _ = sock.recvfrom(65535)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    resp = decode_message(resp_wire)
    if resp.header.tc:
        return send_tcp_dns(msg, server, port, timeout=timeout)
    return resp, elapsed_ms


def send_tcp_dns(msg: DNSMessage, server: str, port: int = 53, timeout: float = 3.0) -> tuple[DNSMessage, float]:
    """Send a DNS query over TCP (2-byte length prefix) and return (decoded_response, elapsed_ms)."""
    wire = encode_message(msg)
    framed = struct.pack("!H", len(wire)) + wire
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    start = time.perf_counter()
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, port))
        sock.sendall(framed)
        len_buf = _recv_exact(sock, 2)
        resp_len = struct.unpack("!H", len_buf)[0]
        resp_wire = _recv_exact(sock, resp_len)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return decode_message(resp_wire), elapsed_ms


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF reading TCP DNS message")
        buf.extend(chunk)
    return bytes(buf)


def send_doh_dns(msg: DNSMessage, url: str, timeout: float = 5.0) -> tuple[DNSMessage, float]:
    """Send a DNS query over RFC 8484 DoH (POST application/dns-message)."""
    wire = encode_message(msg)
    req = urllib.request.Request(
        url,
        data=wire,
        method="POST",
        headers={
            "Content-Type": "application/dns-message",
            "Accept": "application/dns-message",
            "User-Agent": "edns-poc/1.0",
        },
    )
    start = time.perf_counter()
    ctx = ssl.create_default_context() if url.lower().startswith("https://") else None
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        resp_wire = resp.read()
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return decode_message(resp_wire), elapsed_ms
