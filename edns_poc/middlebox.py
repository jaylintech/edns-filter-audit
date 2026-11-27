"""Transparent DNS Middlebox / Filter Simulator (Comcast SecurityEdge model)."""

from __future__ import annotations

import argparse
import socket
import threading
from collections import Counter
from typing import Any

from .dns_wire import (
    OPT_COOKIE,
    OPT_ECS,
    OPT_NSID,
    OPT_ROAMING_ID,
    OPT_UMBRELLA,
    DNSMessage,
    decode_message,
    encode_ecs,
    encode_message,
)

VALID_MODES = (
    "passthrough",
    "strip-private",
    "security-edge",
    "strip-ecs",
    "strip-all-edns",
    "rewrite-ecs",
)


class MiddleboxProxy:
    """UDP proxy modeling ISP / enterprise transparent DNS interception & EDNS stripping."""

    def __init__(
        self,
        upstream_host: str,
        upstream_port: int,
        mode: str = "security-edge",
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        rewrite_ecs_subnet: str = "198.51.100.0",
        rewrite_ecs_prefix: int = 24,
        verbose: bool = False,
    ) -> None:
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported middlebox mode '{mode}'. Choose from {VALID_MODES}")
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.mode = mode
        self.listen_host = listen_host
        self._requested_listen_port = listen_port
        self.rewrite_ecs_subnet = rewrite_ecs_subnet
        self.rewrite_ecs_prefix = rewrite_ecs_prefix
        self.verbose = verbose

        self.listen_port: int = 0
        self._running = False
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.stats: dict[str, Any] = {
            "mode": mode,
            "forwarded": 0,
            "opt_stripped_count": 0,
            "ecs_rewritten_count": 0,
            "options_stripped_counts": Counter(),
        }

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((self.listen_host, self._requested_listen_port))
        self._sock.settimeout(0.25)
        self.listen_port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=1.5)
            self._thread = None

    def __enter__(self) -> MiddleboxProxy:
        self.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.stop()

    def _serve(self) -> None:
        assert self._sock is not None
        while self._running:
            try:
                data, client_addr = self._sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_packet,
                args=(data, client_addr),
                daemon=True,
            ).start()

    def _handle_packet(self, data: bytes, client_addr: tuple[str, int]) -> None:
        assert self._sock is not None
        out_wire = self.transform_query(data)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up_sock:
            up_sock.settimeout(3.0)
            up_sock.sendto(out_wire, (self.upstream_host, self.upstream_port))
            resp_wire, _ = up_sock.recvfrom(65535)
        final_resp = self.transform_response(resp_wire)
        try:
            self._sock.sendto(final_resp, client_addr)
        except OSError:
            pass

    def transform_query(self, wire: bytes) -> bytes:
        with self._lock:
            self.stats["forwarded"] += 1

        if self.mode == "passthrough":
            return wire

        msg = decode_message(wire)
        if msg.opt is None:
            return wire

        stripped_codes: list[int] = []

        if self.mode == "strip-all-edns":
            stripped_codes = [o.code for o in msg.opt.options]
            msg.opt = None
            with self._lock:
                self.stats["opt_stripped_count"] += 1
                for code in stripped_codes:
                    self.stats["options_stripped_counts"][code] += 1
        elif self.mode == "strip-private":
            kept = []
            for o in msg.opt.options:
                if o.code >= OPT_ROAMING_ID or o.code == OPT_UMBRELLA:
                    stripped_codes.append(o.code)
                else:
                    kept.append(o)
            msg.opt.options = kept
        elif self.mode == "security-edge":
            # Models Comcast SecurityEdge / transparent ISP DNS proxy:
            # Strips vendor/private options (>=65001, 26946), NSID, and COOKIE,
            # normalizing upstream UDP payload size to 1232.
            kept = []
            for o in msg.opt.options:
                if o.code >= OPT_ROAMING_ID or o.code in (OPT_UMBRELLA, OPT_NSID, OPT_COOKIE):
                    stripped_codes.append(o.code)
                else:
                    kept.append(o)
            msg.opt.options = kept
            msg.opt.udp_payload_size = 1232
        elif self.mode == "strip-ecs":
            kept = []
            for o in msg.opt.options:
                if o.code == OPT_ECS:
                    stripped_codes.append(o.code)
                else:
                    kept.append(o)
            msg.opt.options = kept
        elif self.mode == "rewrite-ecs":
            kept = [o for o in msg.opt.options if o.code != OPT_ECS]
            kept.append(encode_ecs(self.rewrite_ecs_subnet, src_prefix=self.rewrite_ecs_prefix))
            msg.opt.options = kept
            with self._lock:
                self.stats["ecs_rewritten_count"] += 1

        if stripped_codes and self.mode != "strip-all-edns":
            with self._lock:
                for code in stripped_codes:
                    self.stats["options_stripped_counts"][code] += 1

        if self.verbose and stripped_codes:
            print(f"[Middlebox/{self.mode}] Stripped EDNS options: {stripped_codes}")

        return encode_message(msg)

    def transform_response(self, wire: bytes) -> bytes:
        if self.mode not in ("security-edge", "strip-all-edns"):
            return wire
        msg = decode_message(wire)
        if msg.opt is None:
            return wire
        if self.mode == "strip-all-edns":
            msg.opt = None
        elif self.mode == "security-edge":
            # Transparent proxies often strip upstream NSID/COOKIE in responses too
            msg.opt.options = [o for o in msg.opt.options if o.code not in (OPT_NSID, OPT_COOKIE)]
        return encode_message(msg)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run standalone EDNS0 Middlebox / SecurityEdge Simulator")
    parser.add_argument("--upstream", default="127.0.0.1:5353", help="Upstream DNS host:port")
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, default=5354)
    parser.add_argument("--mode", choices=VALID_MODES, default="security-edge")
    args = parser.parse_args()

    up_host, up_port_s = args.upstream.rsplit(":", 1)
    proxy = MiddleboxProxy(
        upstream_host=up_host,
        upstream_port=int(up_port_s),
        mode=args.mode,
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        verbose=True,
    )
    proxy.start()
    print(f"MiddleboxProxy ({args.mode}) listening on {args.listen_host}:{proxy.listen_port} -> {args.upstream}")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        proxy.stop()


if __name__ == "__main__":
    main()
