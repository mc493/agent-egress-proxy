"""Command-line entrypoint for agent-egress-proxy."""

from __future__ import annotations

import argparse
import math
import subprocess
import sys
import time
from typing import List, Optional

from agent_egress_proxy.proxy import (
    DEFAULT_CLIENT_TIMEOUT,
    DEFAULT_MAX_CONNECTIONS,
    MAX_CLIENT_TIMEOUT,
    MAX_CONNECTIONS_CAP,
    MAX_RESPONSE_BYTES,
    MAX_RESPONSE_BYTES_CAP,
    AgentEgressProxy,
    EgressPolicy,
    build_sandbox_env,
)


def _positive_finite_float(raw: str) -> float:
    try:
        val = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid float value: {raw!r}") from exc
    if not math.isfinite(val) or val <= 0.0 or val > MAX_CLIENT_TIMEOUT:
        raise argparse.ArgumentTypeError(f"must be a finite number in (0, {MAX_CLIENT_TIMEOUT}]")
    return val


def _bounded_int(min_val: int, max_val: Optional[int] = None):
    def _parse(raw: str) -> int:
        try:
            val = int(raw)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"invalid integer value: {raw!r}") from exc
        if val < min_val or (max_val is not None and val > max_val):
            bound = f"[{min_val}, {max_val}]" if max_val is not None else f">= {min_val}"
            raise argparse.ArgumentTypeError(f"must be an integer {bound}")
        return val

    return _parse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-egress-proxy",
        description="Default-deny HTTP/HTTPS egress proxy with host-side credential injection for sandboxed AI agents.",
    )
    parser.add_argument("--policy", required=True, help="Path to JSON egress proxy policy file")
    parser.add_argument("--ioc-file", default=None, help="Optional JSON IOC denylist file (overrides allow rules)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument(
        "--port",
        type=_bounded_int(0, 65535),
        default=8690,
        help="Listen port (default: 8690; use 0 for ephemeral)",
    )
    parser.add_argument("--audit-log", default=None, help="Optional JSONL audit log output path")
    parser.add_argument(
        "--max-response-bytes",
        type=_bounded_int(1, MAX_RESPONSE_BYTES_CAP),
        default=MAX_RESPONSE_BYTES,
        help=(
            f"Maximum upstream response body size in bytes "
            f"(default: {MAX_RESPONSE_BYTES}, max: {MAX_RESPONSE_BYTES_CAP})"
        ),
    )
    parser.add_argument(
        "--client-timeout",
        type=_positive_finite_float,
        default=DEFAULT_CLIENT_TIMEOUT,
        help=f"Absolute monotonic request deadline in seconds (default: {DEFAULT_CLIENT_TIMEOUT})",
    )
    parser.add_argument(
        "--max-connections",
        type=_bounded_int(1, MAX_CONNECTIONS_CAP),
        default=DEFAULT_MAX_CONNECTIONS,
        help=f"Maximum concurrent client connections (default: {DEFAULT_MAX_CONNECTIONS})",
    )
    parser.add_argument(
        "--allow-private-targets",
        action="store_true",
        help="Allow loopback/RFC1918 targets (intended for local hermetic testing only)",
    )
    parser.add_argument(
        "--unsafe-allow-non-loopback",
        action="store_true",
        help="Allow binding the unauthenticated listener to a non-loopback address (requires firewall/mTLS)",
    )
    parser.add_argument(
        "cmd",
        nargs=argparse.REMAINDER,
        help="Optional command to execute inside the sanitized proxy environment (pass after --)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    policy = EgressPolicy.from_file(
        args.policy,
        allow_private_targets=args.allow_private_targets,
        ioc_path=args.ioc_file,
    )
    if args.unsafe_allow_non_loopback:
        print(
            "[agent-egress-proxy] WARNING: --unsafe-allow-non-loopback enabled; "
            "ensure strict firewall or mTLS isolation protects this listener.",
            file=sys.stderr,
            flush=True,
        )
    with AgentEgressProxy(
        policy=policy,
        host=args.host,
        port=args.port,
        audit_log_path=args.audit_log,
        max_response_bytes=args.max_response_bytes,
        allow_non_loopback=args.unsafe_allow_non_loopback,
        client_timeout=args.client_timeout,
        max_connections=args.max_connections,
    ) as proxy:
        print(
            f"[agent-egress-proxy] listening on {proxy.proxy_url} (ephemeral CA: {proxy.ca_cert_path})",
            flush=True,
        )
        try:
            cmd = list(args.cmd)
            if cmd and cmd[0] == "--":
                cmd = cmd[1:]
            if cmd:
                child_env = build_sandbox_env(proxy.proxy_url, proxy.ca_cert_path, policy)
                res = subprocess.run(cmd, env=child_env, check=False)
                return int(res.returncode)
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    sys.exit(main())
