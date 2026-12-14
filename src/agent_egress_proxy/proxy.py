"""Default-deny egress proxy and host-side credential injection engine.

Implements four defense-in-depth controls for sandboxed AI agent execution:

1. Default-Deny Egress Policy:
   Denies all outbound HTTP and HTTPS origins, HTTP methods, and request paths
   not explicitly allowlisted in the proxy JSON policy.
2. Host-Side Credential Substitution:
   Sandboxed child processes receive only inert placeholder tokens in
   ``guest_env`` (for example, ``GITHUB_TOKEN=placeholder-github-token``). When
   an outbound request matches an allowlisted ``(origin, method, path_prefix)``
   rule, the host proxy swaps the placeholder header for the real host
   ``secret_env`` value in transit.
3. Redirect, Path-Traversal, and SSRF Hardening:
   - Disables automatic HTTP redirect following (``follow_redirects=False``) so
     an allowlisted origin cannot bounce injected credentials to a third-party
     host via a 301/302/307/308 redirect.
   - Rejects dot-segment traversal (``..``, ``%2e%2e``, ``%252e%252e``),
     backslashes, and null bytes before prefix matching.
   - Blocks loopback, RFC 1918, CGNAT (100.64.0.0/10), link-local/IMDS
     (169.254.0.0/16), unspecified (0.0.0.0, ::), and IPv4-mapped IPv6 private
     targets by default unless ``allow_private_targets=True`` is explicitly set
     for local hermetic testing.
   - Redacts raw secret values from all audit records and error payloads.
4. Ephemeral TLS Inspection CA:
   Generates a per-session root CA in a mode-0700 temporary directory and mints
   leaf certificates with a bounded LRU cache (``MAX_LEAF_CACHE = 256``) for
   ``CONNECT`` tunnels.
"""

from __future__ import annotations

import collections
import contextlib
import datetime
import hmac
import http
import http.server
import ipaddress
import json
import os
import shutil
import socket
import socketserver
import ssl
import tempfile
import threading
import urllib.parse
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

import httpcore
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

MAX_LEAF_CACHE = 256
MAX_HEADER_COUNT = 128
MAX_HEADER_BYTES = 64 * 1024  # 64 KiB total inbound header block cap
MAX_DECODE_PASSES = 10
MAX_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB inbound request body safety cap
MAX_RESPONSE_BYTES = 25 * 1024 * 1024  # 25 MiB upstream response body safety cap
DEFAULT_CLIENT_TIMEOUT = 15.0  # seconds per client socket read/write deadline
DEFAULT_MAX_CONNECTIONS = 64  # bounded concurrent client handlers
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BLOCKED_INTERNAL_SUFFIXES = (".localhost", ".local", ".internal")
_BLOCKED_INTERNAL_HOSTS = frozenset({"localhost", "localhost.localdomain", "metadata.google.internal"})

RESERVED_SANDBOX_ENV_KEYS = frozenset(
    {
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
    }
)
_RESERVED_SANDBOX_ENV_LOWER = frozenset(k.lower() for k in RESERVED_SANDBOX_ENV_KEYS)
_VALID_METHOD_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


class SSRFBlockedError(ValueError):
    """Raised when a target host, resolved IP, or socket violates SSRF policy."""

SENSITIVE_HOST_ENV_KEYS = (
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "CLOUDFLARE_API_TOKEN",
    "CF_API_TOKEN",
)


def _normalize_origin(scheme: str, host: str, port: Optional[int]) -> str:
    sch = scheme.lower().strip()
    h = host.lower().strip()
    if port is None:
        return f"{sch}://{h}"
    if (sch == "http" and port == 80) or (sch == "https" and port == 443):
        return f"{sch}://{h}"
    return f"{sch}://{h}:{port}"


def _parse_origin(origin_url: str) -> Tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(origin_url.strip())
    scheme = (parsed.scheme or "https").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported origin scheme: {scheme!r}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"Invalid origin URL: {origin_url!r}")
    port = parsed.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def _canonicalize_and_validate_path(path: str) -> Optional[str]:
    """Validates request path against null-byte, backslash, and traversal bypasses.

    Iteratively percent-decodes up to ``MAX_DECODE_PASSES`` passes until
    convergence, failing closed (returning ``None``) on non-converging multi-encoded
    payloads, dot-segments (``.``, ``..``), backslashes, or null bytes.
    """
    raw_clean = path.split("?", 1)[0] or "/"
    if not raw_clean.startswith("/"):
        return None
    if "\x00" in raw_clean or "\\" in raw_clean:
        return None
    for seg in raw_clean.split("/"):
        if seg in (".", ".."):
            return None

    decoded = raw_clean
    converged = False
    for _ in range(MAX_DECODE_PASSES):
        nxt = urllib.parse.unquote(decoded)
        if "\x00" in nxt or "\\" in nxt:
            return None
        for seg in nxt.split("/"):
            if seg in (".", ".."):
                return None
        if nxt == decoded:
            converged = True
            break
        decoded = nxt

    if not converged and urllib.parse.unquote(decoded) != decoded:
        return None

    return decoded


def _path_matches_prefix(path: str, prefix: str) -> bool:
    """Enforces path-segment boundary matching so ``/repos`` never matches ``/repository-private``."""
    if prefix == "/":
        return path.startswith("/")
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix or path.startswith(f"{prefix}/")


def _is_loopback_bind_host(host: str) -> bool:
    """Returns True only if host is ``localhost`` or a loopback IP literal (127.0.0.0/8, ::1)."""
    clean = host.strip("[]").strip().lower().rstrip(".")
    if clean == "localhost":
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def _is_private_or_reserved_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    return False


def _default_resolve_host(host: str, port: Optional[int]) -> List[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addrs: List[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in addrs:
            addrs.append(sockaddr[0])
    return addrs


def resolve_public_host_ips(
    host: str,
    port: Optional[int] = None,
    resolve_fn: Optional[Callable[[str, Optional[int]], List[str]]] = None,
) -> List[str]:
    """Resolves ``host`` and validates EVERY returned IP is globally routable.

    Fails closed (raises ``SSRFBlockedError``) on internal hostnames, DNS errors,
    empty answers, scoped link-local addresses, or split-answer DNS containing any
    private, loopback, CGNAT, IMDS, or reserved IP.
    """
    clean = host.strip("[]").strip().lower().rstrip(".")
    if (
        not clean
        or clean in _BLOCKED_INTERNAL_HOSTS
        or any(clean.endswith(sfx) for sfx in _BLOCKED_INTERNAL_SUFFIXES)
    ):
        raise SSRFBlockedError(f"Blocked internal hostname: {host!r}")

    if "%" in clean:
        raise SSRFBlockedError(f"Blocked scoped address: {host!r}")

    resolved: List[str]
    try:
        ipaddress.ip_address(clean)
        resolved = [clean]
    except ValueError:
        resolver = resolve_fn or _default_resolve_host
        try:
            raw_addrs = resolver(clean, port)
        except Exception as exc:
            raise SSRFBlockedError(f"DNS resolution failed for {clean!r}: {exc}") from exc
        resolved = list(dict.fromkeys(str(a).strip() for a in raw_addrs if str(a).strip()))

    if not resolved:
        raise SSRFBlockedError(f"DNS resolution returned zero addresses for {clean!r}")

    for addr_str in resolved:
        if "%" in addr_str:
            raise SSRFBlockedError(f"Blocked scoped address {addr_str!r} for {clean!r}")
        try:
            ip = ipaddress.ip_address(addr_str)
        except ValueError as exc:
            raise SSRFBlockedError(f"Invalid resolved IP {addr_str!r} for {clean!r}") from exc
        if _is_private_or_reserved_ip(ip):
            raise SSRFBlockedError(f"Blocked private/reserved IP {addr_str!r} for {clean!r}")

    # Prefer validated IPv4 addresses first, followed by validated IPv6 addresses
    ipv4s = [a for a in resolved if ":" not in a]
    ipv6s = [a for a in resolved if ":" in a]
    return ipv4s + ipv6s


def _is_private_or_reserved_host(
    host: str,
    resolve_fn: Optional[Callable[[str, Optional[int]], List[str]]] = None,
) -> bool:
    """Checks whether host is blocked or fails closed on DNS/SSRF validation."""
    try:
        resolve_public_host_ips(host, resolve_fn=resolve_fn)
        return False
    except SSRFBlockedError:
        return True


class SSRFPinnedNetworkBackend(httpcore.NetworkBackend):
    """Thread-safe httpcore network backend that pins TCP connects to validated public IPs.

    Closes TTL=0 DNS-rebinding TOCTOU windows by dialing the pre-validated IP literal
    directly while letting httpcore perform TLS SNI and X.509 certificate verification
    against the original DNS hostname. Unconditionally blocks Unix domain sockets.
    """

    def __init__(
        self,
        *,
        allow_private_targets: bool = False,
        resolve_fn: Optional[Callable[[str, Optional[int]], List[str]]] = None,
        inner: Optional[httpcore.NetworkBackend] = None,
    ):
        self._allow_private_targets = allow_private_targets
        self._resolve_fn = resolve_fn
        self._inner = inner or httpcore.SyncBackend()
        self._local = threading.local()

    @contextlib.contextmanager
    def pin_host(self, host: str, pinned_ips: Union[str, Sequence[str]]) -> Iterator[None]:
        """Pins ``host -> (validated_ip, ...)`` strictly for the current thread's upstream call."""
        norm = host.strip("[]").strip().lower().rstrip(".")
        ip_tuple = (pinned_ips,) if isinstance(pinned_ips, str) else tuple(pinned_ips)
        if not ip_tuple:
            raise SSRFBlockedError(f"Empty pinned IP list for {host!r}")
        prev = getattr(self._local, "pinned", None)
        merged = dict(prev) if prev else {}
        merged[norm] = ip_tuple
        self._local.pinned = merged
        try:
            yield
        finally:
            self._local.pinned = prev

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        if self._allow_private_targets:
            return self._inner.connect_tcp(
                host,
                port,
                timeout=timeout,
                local_address=local_address,
                socket_options=socket_options,
            )

        norm = host.strip("[]").strip().lower().rstrip(".")
        pinned_map: Optional[Dict[str, Tuple[str, ...]]] = getattr(self._local, "pinned", None)
        pinned_tuple: Optional[Tuple[str, ...]] = pinned_map.get(norm) if pinned_map else None

        candidate_ips: Tuple[str, ...]
        if pinned_tuple is not None:
            for ip_str in pinned_tuple:
                if "%" in ip_str:
                    raise SSRFBlockedError(f"Blocked scoped pinned IP: {ip_str!r}")
                try:
                    ip_obj = ipaddress.ip_address(ip_str)
                except ValueError as exc:
                    raise SSRFBlockedError(f"Invalid pinned IP: {ip_str!r}") from exc
                if _is_private_or_reserved_ip(ip_obj):
                    raise SSRFBlockedError(f"Pinned IP failed SSRF invariant: {ip_str!r}")
            candidate_ips = pinned_tuple
        else:
            candidate_ips = tuple(resolve_public_host_ips(norm, port, resolve_fn=self._resolve_fn))

        last_exc: Optional[Exception] = None
        for target_ip in candidate_ips:
            try:
                return self._inner.connect_tcp(
                    target_ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (OSError, httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_exc = exc
                continue
        if last_exc is not None:
            raise last_exc
        raise SSRFBlockedError(f"No validated IP addresses available for {host!r}")

    def connect_unix_socket(
        self,
        path: str,
        timeout: Optional[float] = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        raise SSRFBlockedError(f"Unix domain socket egress is prohibited: {path!r}")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class _SSRFPinnedTransport(httpx.HTTPTransport):
    """Synchronous httpx transport backed by ``SSRFPinnedNetworkBackend``."""

    def __init__(
        self,
        backend: SSRFPinnedNetworkBackend,
        *,
        verify: Any = True,
    ):
        ssl_context = httpx.create_ssl_context(verify=verify, trust_env=False)
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            network_backend=backend,
            max_connections=32,
            max_keepalive_connections=0,
            http1=True,
            http2=False,
        )


def _iter_header_pairs(
    headers: Union[Sequence[Tuple[str, str]], Dict[str, str]],
) -> List[Tuple[str, str]]:
    """Normalizes dict or ordered multi-value header pairs into a list of (name, value) tuples."""
    if isinstance(headers, dict):
        return list(headers.items())
    return [(str(k), str(v)) for k, v in headers]


def _parse_bounded_content_length(
    headers: Union[Sequence[Tuple[str, str]], Dict[str, str]],
) -> Tuple[int, Optional[Tuple[int, str]]]:
    """Validates HTTP request framing on ordered multi-value headers (RFC 9112 smuggling defense).

    Rejects:
      - Excess header counts (> MAX_HEADER_COUNT, 431)
      - Duplicate Content-Length headers regardless of casing (400)
      - Comma-delimited Content-Length lists or non-digit values (400)
      - Combined Transfer-Encoding + Content-Length (CL.TE / TE.CL smuggling, 400)
      - Any unsupported Transfer-Encoding header (411)
      - Oversized bodies (> MAX_BODY_BYTES, 413)
    """
    pairs = _iter_header_pairs(headers)
    if len(pairs) > MAX_HEADER_COUNT:
        return 0, (431, f"Too many request headers (max {MAX_HEADER_COUNT})\n")
    total_header_bytes = sum(len(k) + len(v) + 4 for k, v in pairs)
    if total_header_bytes > MAX_HEADER_BYTES:
        return 0, (431, f"Request headers exceed maximum allowed size ({MAX_HEADER_BYTES} bytes)\n")

    cl_val: Optional[str] = None
    has_transfer_encoding = False
    for k, v in pairs:
        if not k or any(ch in k for ch in (" ", "\t", "\r", "\n", "\x00")):
            return 0, (400, "Malformed HTTP header name rejected\n")
        if any(ch in v for ch in ("\r", "\n", "\x00")):
            return 0, (400, "Malformed HTTP header value rejected\n")
        kl = k.lower()
        if kl == "content-length":
            if cl_val is not None:
                return 0, (400, "Duplicate Content-Length header rejected\n")
            cl_val = v.strip()
        elif kl == "transfer-encoding":
            has_transfer_encoding = True

    if has_transfer_encoding:
        if cl_val is not None:
            return 0, (400, "Ambiguous Transfer-Encoding with Content-Length rejected\n")
        return 0, (411, "Transfer-Encoding is not supported; explicit Content-Length required\n")

    if cl_val is None:
        return 0, None

    if "," in cl_val:
        return 0, (400, "Multiple Content-Length values rejected\n")
    if cl_val.startswith("-"):
        return 0, (400, "Negative Content-Length header rejected\n")
    if not cl_val.isascii() or not cl_val.isdigit():
        return 0, (400, "Malformed Content-Length header\n")

    nbytes = int(cl_val)
    if nbytes > MAX_BODY_BYTES:
        return 0, (413, f"Request body exceeds maximum allowed size ({MAX_BODY_BYTES} bytes)\n")
    return nbytes, None


class EgressRule:
    """Single allowlisted ``(origin, methods, path_prefixes, credential)`` rule (fail-closed schema)."""

    def __init__(self, raw: Dict[str, Any]):
        if not isinstance(raw, dict):
            raise ValueError("Allow rule must be a JSON object")
        origin_raw = raw.get("origin")
        if not isinstance(origin_raw, str) or not origin_raw.strip():
            raise ValueError("Allow rule 'origin' must be a non-empty string")
        self.scheme, self.host, self.port = _parse_origin(origin_raw.strip())
        self.origin = _normalize_origin(self.scheme, self.host, self.port)

        if "methods" in raw:
            methods = raw["methods"]
            if not isinstance(methods, list) or not methods:
                raise ValueError("Allow rule 'methods' must be a non-empty list of HTTP method strings")
            parsed_methods = set()
            for m in methods:
                if not isinstance(m, str) or not m.strip():
                    raise ValueError(f"Invalid HTTP method entry in rule: {m!r}")
                mu = m.strip().upper()
                if not set(mu).issubset(_VALID_METHOD_CHARS):
                    raise ValueError(f"Invalid HTTP method token in rule: {m!r}")
                parsed_methods.add(mu)
            self.methods = parsed_methods
        else:
            self.methods = {"GET"}

        has_snake_pfx = "path_prefixes" in raw
        has_camel_pfx = "pathPrefixes" in raw
        if has_snake_pfx or has_camel_pfx:
            prefixes = raw["path_prefixes"] if has_snake_pfx else raw["pathPrefixes"]
            if not isinstance(prefixes, list):
                raise ValueError("Allow rule 'path_prefixes' must be a list of strings")
            validated_prefixes: List[str] = []
            for p in prefixes:
                if not isinstance(p, str) or not p.startswith("/"):
                    raise ValueError(f"Allow rule path prefix must be a string starting with '/': {p!r}")
                if any(ch in p for ch in ("?", "#", "\\", "\x00")) or _canonicalize_and_validate_path(p) is None:
                    raise ValueError(f"Malformed or unsafe path prefix in rule: {p!r}")
                validated_prefixes.append(p)
            self.path_prefixes = validated_prefixes
        else:
            self.path_prefixes = []

        self.credential: Optional[Dict[str, Any]] = None
        if "credential" in raw and raw["credential"] is not None:
            cred = raw["credential"]
            if not isinstance(cred, dict):
                raise ValueError("Allow rule 'credential' must be a JSON object")
            header_name = cred.get("header")
            secret_env = cred.get("secret_env") if "secret_env" in cred else cred.get("secretEnv")
            placeholder = cred.get("placeholder")
            prefix = cred.get("prefix", "")
            allow_sub = cred.get("allow_substring", cred.get("allowSubstring", False))
            require_cred = cred.get("require_credential", cred.get("requireCredential", False))

            if not isinstance(header_name, str) or not header_name.strip():
                raise ValueError("credential.header must be a non-empty string")
            if any(ch in header_name.strip() for ch in (" ", "\t", "\r", "\n", "\x00", ":")):
                raise ValueError(f"credential.header contains invalid characters: {header_name!r}")
            if not isinstance(secret_env, str) or not secret_env.strip():
                raise ValueError("credential.secret_env must be a non-empty string")
            if not isinstance(placeholder, str) or not placeholder.strip():
                raise ValueError("credential.placeholder must be a non-empty, non-whitespace string")
            if not isinstance(prefix, str):
                raise ValueError("credential.prefix must be a string")
            if not isinstance(allow_sub, bool):
                raise ValueError("credential.allow_substring must be a boolean")
            if not isinstance(require_cred, bool):
                raise ValueError("credential.require_credential must be a boolean")

            self.credential = {
                "header": header_name.strip(),
                "placeholder": placeholder,
                "secret_env": secret_env.strip(),
                "prefix": prefix,
                "allow_substring": allow_sub,
                "require_credential": require_cred,
            }

    def matches_host_port(self, scheme: str, host: str, port: int) -> bool:
        return (
            self.scheme == scheme.lower()
            and self.host == host.lower()
            and self.port == port
        )

    def matches_request(self, scheme: str, host: str, port: int, method: str, path: str) -> bool:
        if not self.matches_host_port(scheme, host, port):
            return False
        if method.upper() not in self.methods:
            return False
        decoded_path = _canonicalize_and_validate_path(path)
        if decoded_path is None:
            return False
        if self.path_prefixes:
            raw_clean = path.split("?", 1)[0] or "/"
            if not any(
                _path_matches_prefix(decoded_path, pfx) and _path_matches_prefix(raw_clean, pfx)
                for pfx in self.path_prefixes
            ):
                return False
        return True


def _load_ioc_denylist(ioc_path: Optional[str]) -> Dict[str, List[str]]:
    """Loads URL/host/User-Agent IOC denylists from JSON.

    Fails closed (raises ``ValueError``) if an explicit ``ioc_path`` is
    configured but missing, unreadable, or malformed.
    """
    empty: Dict[str, List[str]] = {"url_prefixes": [], "hosts": [], "user_agents": []}
    if not ioc_path:
        return empty
    try:
        with open(ioc_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to load IOC denylist from {ioc_path!r}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"IOC denylist root must be a JSON object: {ioc_path!r}")
    return {
        "url_prefixes": [str(u).strip().lower() for u in data.get("blocked_url_prefixes", []) if str(u).strip()],
        "hosts": [str(h).strip().lower() for h in data.get("blocked_hosts", []) if str(h).strip()],
        "user_agents": [str(ua).strip().lower() for ua in data.get("blocked_user_agents", []) if str(ua).strip()],
    }


class EgressPolicy:
    """Default-deny egress policy with optional IOC denylist overrides."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        allow_private_targets: bool = False,
        ioc_path: Optional[str] = None,
    ):
        if config is not None and not isinstance(config, dict):
            raise ValueError("Proxy policy config must be a JSON object")
        cfg = config if config is not None else {}

        if "allow_private_targets" in cfg:
            if not isinstance(cfg["allow_private_targets"], bool):
                raise ValueError("Policy 'allow_private_targets' must be a boolean")
            self.allow_private_targets = cfg["allow_private_targets"]
        else:
            self.allow_private_targets = bool(allow_private_targets)

        raw_allow = cfg.get("allow", [])
        if not isinstance(raw_allow, list):
            raise ValueError("Policy 'allow' must be a list of allow rule objects")
        self.rules: List[EgressRule] = [EgressRule(raw_rule) for raw_rule in raw_allow]

        has_snake_ge = "guest_env" in cfg
        has_camel_ge = "guestEnv" in cfg
        raw_guest_env = cfg["guest_env"] if has_snake_ge else (cfg["guestEnv"] if has_camel_ge else {})
        if not isinstance(raw_guest_env, dict):
            raise ValueError("Policy 'guest_env' must be a JSON object")
        self.guest_env: Dict[str, str] = {}
        for k, v in raw_guest_env.items():
            if not isinstance(k, str) or not k.strip() or not isinstance(v, str):
                raise ValueError(f"Policy 'guest_env' entries must be string key/value pairs: {k!r}")
            if k.strip().lower() in _RESERVED_SANDBOX_ENV_LOWER:
                raise ValueError(f"Policy 'guest_env' cannot override reserved security variable: {k!r}")
            self.guest_env[k] = v

        has_snake_se = "strip_env" in cfg
        has_camel_se = "stripEnv" in cfg
        raw_strip_env = cfg["strip_env"] if has_snake_se else (cfg["stripEnv"] if has_camel_se else [])
        if not isinstance(raw_strip_env, list) or not all(isinstance(k, str) and k.strip() for k in raw_strip_env):
            raise ValueError("Policy 'strip_env' must be a list of non-empty strings")
        self.strip_env: List[str] = [k.strip() for k in raw_strip_env]

        for field_name in ("blocked_url_prefixes", "blocked_hosts", "blocked_user_agents"):
            if field_name in cfg and (
                not isinstance(cfg[field_name], list) or not all(isinstance(x, str) for x in cfg[field_name])
            ):
                raise ValueError(f"Policy '{field_name}' must be a list of strings")

        effective_ioc_path = cfg.get("ioc_path", ioc_path)
        if effective_ioc_path is not None and not isinstance(effective_ioc_path, str):
            raise ValueError("Policy 'ioc_path' must be a string path")
        iocs = _load_ioc_denylist(effective_ioc_path)
        self.blocked_url_prefixes: List[str] = sorted(
            set(iocs["url_prefixes"])
            | {u.strip().lower() for u in cfg.get("blocked_url_prefixes", []) if u.strip()}
        )
        self.blocked_hosts: set[str] = set(iocs["hosts"]) | {
            h.strip().lower() for h in cfg.get("blocked_hosts", []) if h.strip()
        }
        self.blocked_user_agents: set[str] = set(iocs["user_agents"]) | {
            ua.strip().lower() for ua in cfg.get("blocked_user_agents", []) if ua.strip()
        }

    @classmethod
    def from_file(
        cls,
        path: str,
        allow_private_targets: bool = False,
        ioc_path: Optional[str] = None,
    ) -> "EgressPolicy":
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            raise ValueError("Proxy policy root must be a JSON object")
        return cls(raw, allow_private_targets=allow_private_targets, ioc_path=ioc_path)

    def match_ioc_block(
        self,
        url: str,
        host: str,
        headers: Optional[Union[Sequence[Tuple[str, str]], Dict[str, str]]] = None,
    ) -> Optional[str]:
        """Returns IOC match reason if destination or headers match a threat indicator."""
        clean_host = host.strip("[]").lower().rstrip(".")
        if clean_host in self.blocked_hosts:
            return f"blocked_host:{clean_host}"
        clean_url = url.lower()
        for prefix in self.blocked_url_prefixes:
            if clean_url.startswith(prefix):
                return f"blocked_url_prefix:{prefix}"
        if headers and self.blocked_user_agents:
            for k, v in _iter_header_pairs(headers):
                if k.lower() == "user-agent":
                    ua = str(v).strip().lower()
                    if any(bad_ua in ua for bad_ua in self.blocked_user_agents):
                        return f"blocked_user_agent:{ua}"
        return None

    def allows_connect(self, host: str, port: int) -> bool:
        if host.strip("[]").lower() in self.blocked_hosts:
            return False
        scheme = "https" if port != 80 else "http"
        return any(
            r.matches_host_port(scheme, host, port) or r.matches_host_port("https", host, port)
            for r in self.rules
        )

    def match_request(self, scheme: str, host: str, port: int, method: str, path: str) -> Optional[EgressRule]:
        for rule in self.rules:
            if rule.matches_request(scheme, host, port, method, path):
                return rule
        return None

    def collect_secret_values(self, host_env: Optional[Dict[str, str]] = None) -> List[str]:
        env = host_env if host_env is not None else os.environ
        secrets: List[str] = []
        for rule in self.rules:
            if rule.credential:
                val = env.get(rule.credential["secret_env"], "")
                if val:
                    secrets.append(val)
        return secrets


class EphemeralCertAuthority:
    """In-memory ephemeral CA and bounded LRU leaf certificate minter."""

    def __init__(self, cert_dir: str):
        self.cert_dir = cert_dir
        self._lock = threading.Lock()
        self._leaf_cache: collections.OrderedDict[str, Tuple[str, str]] = collections.OrderedDict()

        self.ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = issuer = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "Agent Egress Proxy Ephemeral CA")]
        )
        self.ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(self.ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.ca_key.public_key()), critical=False)
            .sign(self.ca_key, hashes.SHA256())
        )
        self.ca_cert_path = os.path.join(self.cert_dir, "agent-egress-proxy-ca.crt")
        with open(self.ca_cert_path, "wb") as f:
            f.write(self.ca_cert.public_bytes(serialization.Encoding.PEM))
        os.chmod(self.ca_cert_path, 0o644)

    def get_leaf_cert_paths(self, hostname: str) -> Tuple[str, str]:
        host = hostname.lower().strip()
        with self._lock:
            if host in self._leaf_cache:
                self._leaf_cache.move_to_end(host)
                return self._leaf_cache[host]

            leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            now = datetime.datetime.now(datetime.timezone.utc)
            san_list: List[x509.GeneralName] = []
            try:
                san_list.append(x509.IPAddress(ipaddress.ip_address(host.strip("[]"))))
            except ValueError:
                san_list.append(x509.DNSName(host))

            leaf_cert = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
                .issuer_name(self.ca_cert.subject)
                .public_key(leaf_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
                .add_extension(
                    x509.BasicConstraints(ca=False, path_length=None),
                    critical=True,
                )
                .add_extension(
                    x509.AuthorityKeyIdentifier.from_issuer_public_key(self.ca_key.public_key()),
                    critical=False,
                )
                .add_extension(
                    x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
                    critical=False,
                )
                .sign(self.ca_key, hashes.SHA256())
            )

            safe_name = "".join(c if c.isalnum() or c in ".-_" else "_" for c in host)[:48]
            cert_path = os.path.join(self.cert_dir, f"leaf_{safe_name}.crt")
            key_path = os.path.join(self.cert_dir, f"leaf_{safe_name}.key")
            with open(cert_path, "wb") as cf:
                cf.write(leaf_cert.public_bytes(serialization.Encoding.PEM))
            with open(key_path, "wb") as kf:
                kf.write(
                    leaf_key.private_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PrivateFormat.TraditionalOpenSSL,
                        encryption_algorithm=serialization.NoEncryption(),
                    )
                )
            os.chmod(key_path, 0o600)

            self._leaf_cache[host] = (cert_path, key_path)
            while len(self._leaf_cache) > MAX_LEAF_CACHE:
                _, (old_c, old_k) = self._leaf_cache.popitem(last=False)
                for p in (old_c, old_k):
                    try:
                        os.remove(p)
                    except OSError:
                        pass
            return cert_path, key_path


def redact_secrets(text: str, secrets: List[str]) -> str:
    """Scrubs all active secret values before emitting logs or error strings."""
    out = text
    for secret in secrets:
        if secret and secret in out:
            out = out.replace(secret, "[REDACTED_SECRET]")
    return out


def resolve_credential_substitution(
    headers: Dict[str, str],
    rule: EgressRule,
    host_env: Optional[Dict[str, str]] = None,
) -> Tuple[Dict[str, str], bool, Optional[Tuple[int, str, str]]]:
    """Substitutes a guest placeholder header with the real host secret, failing closed on errors.

    Returns ``(updated_headers, injected_bool, optional_denial)``, where ``optional_denial``
    is ``(http_status, audit_action, error_message)`` whenever a credential-bearing rule
    encounters a missing host secret, placeholder mismatch, or missing required header.
    """
    env = host_env if host_env is not None else os.environ
    updated = dict(headers)
    if not rule.credential:
        return updated, False, None

    target_hdr = rule.credential["header"]
    placeholder = rule.credential.get("placeholder", "")
    secret_env = rule.credential["secret_env"]
    prefix = rule.credential.get("prefix", "")
    allow_substring = bool(rule.credential.get("allow_substring", False))
    require_cred = bool(rule.credential.get("require_credential", False))

    if not placeholder or not placeholder.strip():
        return updated, False, (500, "DENY_CREDENTIAL_MISCONFIGURED", "Empty credential placeholder rejected\n")

    matched_keys = [k for k in updated if k.lower() == target_hdr.lower()]
    if len(matched_keys) > 1:
        return updated, False, (400, "DENY_MALFORMED_HEADERS", "Duplicate credential header rejected\n")
    if not matched_keys:
        if require_cred:
            return updated, False, (403, "DENY_CREDENTIAL_REQUIRED", "Required credential placeholder header missing\n")
        return updated, False, None

    matched_key = matched_keys[0]
    guest_val = updated[matched_key]
    exact_match = hmac.compare_digest(guest_val.encode("utf-8"), placeholder.encode("utf-8"))
    sub_match = allow_substring and (placeholder in guest_val)
    if not exact_match and not sub_match:
        return (
            updated,
            False,
            (403, "DENY_CREDENTIAL_MISMATCH", "Credential header does not match configured placeholder\n"),
        )

    secret_val = env.get(secret_env, "")
    if not secret_val:
        return (
            updated,
            False,
            (
                503,
                "DENY_MISSING_CREDENTIAL",
                "Configured host credential is missing; refusing to forward placeholder\n",
            ),
        )

    if not exact_match and sub_match:
        updated[matched_key] = guest_val.replace(placeholder, secret_val)
        return updated, True, None

    if prefix and not secret_val.startswith(prefix):
        updated[matched_key] = f"{prefix}{secret_val}"
    else:
        updated[matched_key] = secret_val
    return updated, True, None


def substitute_credential_headers(
    headers: Dict[str, str],
    rule: EgressRule,
    host_env: Optional[Dict[str, str]] = None,
) -> Tuple[Dict[str, str], bool]:
    """Replaces a guest placeholder header value with the real host secret.

    Returns ``(updated_headers, injected_bool)``.
    """
    updated, injected, _ = resolve_credential_substitution(headers, rule, host_env=host_env)
    return updated, injected


def build_sandbox_env(
    proxy_url: str,
    ca_cert_path: str,
    policy: EgressPolicy,
    base_env: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Builds a sanitized child environment for sandboxed agent execution.

    Strips sensitive host environment variables, exposes non-reserved
    ``guest_env`` placeholder entries, and applies mandatory proxy and CA
    settings last so guest entries can never weaken proxy interception.
    """
    src = dict(base_env if base_env is not None else os.environ)
    strip_keys = set(SENSITIVE_HOST_ENV_KEYS) | set(policy.strip_env)
    for rule in policy.rules:
        if rule.credential:
            strip_keys.add(rule.credential["secret_env"])
    for key in strip_keys:
        src.pop(key, None)

    for gk, gv in policy.guest_env.items():
        if gk.strip().lower() in _RESERVED_SANDBOX_ENV_LOWER:
            continue
        src[gk] = gv

    # Apply mandatory proxy and ephemeral CA settings strictly AFTER guest_env
    src.update(
        {
            "HTTP_PROXY": proxy_url,
            "HTTPS_PROXY": proxy_url,
            "ALL_PROXY": proxy_url,
            "http_proxy": proxy_url,
            "https_proxy": proxy_url,
            "all_proxy": proxy_url,
            "NO_PROXY": "",
            "no_proxy": "",
            "SSL_CERT_FILE": ca_cert_path,
            "REQUESTS_CA_BUNDLE": ca_cert_path,
            "CURL_CA_BUNDLE": ca_cert_path,
            "NODE_EXTRA_CA_CERTS": ca_cert_path,
        }
    )
    return src


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class AgentEgressProxy:
    """Thread-safe default-deny HTTP/HTTPS MITM proxy with host secret injection."""

    def __init__(
        self,
        policy: EgressPolicy,
        host: str = "127.0.0.1",
        port: int = 0,
        host_env: Optional[Dict[str, str]] = None,
        upstream_ca_file: Optional[str] = None,
        audit_log_path: Optional[str] = None,
        timeout: float = 20.0,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        resolve_fn: Optional[Callable[[str, Optional[int]], List[str]]] = None,
        allow_non_loopback: bool = False,
        client_timeout: float = DEFAULT_CLIENT_TIMEOUT,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
    ):
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer")
        if client_timeout <= 0:
            raise ValueError("client_timeout must be positive")
        if max_connections <= 0:
            raise ValueError("max_connections must be a positive integer")
        if not allow_non_loopback and not _is_loopback_bind_host(host):
            raise ValueError(
                f"Refusing to bind unauthenticated proxy to non-loopback address {host!r}; "
                "pass allow_non_loopback=True only behind strict firewall or mTLS isolation"
            )
        self.policy = policy
        self.host = host
        self.host_env = dict(host_env) if host_env is not None else dict(os.environ)
        self.upstream_ca_file = upstream_ca_file
        self.audit_log_path = audit_log_path
        self.max_response_bytes = int(max_response_bytes)
        self.client_timeout = float(client_timeout)
        self.max_connections = int(max_connections)
        self._conn_sem = threading.BoundedSemaphore(self.max_connections)
        self._resolve_fn = resolve_fn
        self._stopped = False
        self._stop_lock = threading.Lock()
        self._tmpdir = tempfile.mkdtemp(prefix="agent_egress_ca_")
        os.chmod(self._tmpdir, 0o700)
        self.ca = EphemeralCertAuthority(self._tmpdir)
        self._audit_lock = threading.Lock()
        self.audit_events: List[Dict[str, Any]] = []
        ssl_verify: Any = True
        if self.upstream_ca_file:
            ssl_verify = ssl.create_default_context(cafile=self.upstream_ca_file)
        self._pinned_backend = SSRFPinnedNetworkBackend(
            allow_private_targets=self.policy.allow_private_targets,
            resolve_fn=self._resolve_fn,
        )
        self._client = httpx.Client(
            transport=_SSRFPinnedTransport(self._pinned_backend, verify=ssl_verify),
            follow_redirects=False,
            timeout=timeout,
            trust_env=False,
        )

        proxy_ref = self

        class ProxyHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def handle(self) -> None:
                if not proxy_ref._conn_sem.acquire(blocking=False):
                    msg = b"Proxy concurrency capacity exceeded\n"
                    try:
                        self.connection.settimeout(2.0)
                        self.connection.sendall(
                            b"HTTP/1.1 503 Service Unavailable\r\n"
                            b"Content-Type: text/plain; charset=utf-8\r\n"
                            + f"Content-Length: {len(msg)}\r\n".encode("latin-1")
                            + b"Connection: close\r\n\r\n"
                            + msg
                        )
                    except OSError:
                        pass
                    return
                try:
                    self.connection.settimeout(proxy_ref.client_timeout)
                    super().handle()
                finally:
                    proxy_ref._conn_sem.release()

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_text(self, code: int, body: str) -> None:
                raw = body.encode("utf-8")
                self.close_connection = True
                self.send_response(code)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def do_CONNECT(self) -> None:
                target = self.path.strip()
                if ":" in target:
                    h, p_str = target.rsplit(":", 1)
                    try:
                        tport = int(p_str)
                    except ValueError:
                        self._send_text(400, "Bad CONNECT port\n")
                        return
                else:
                    h, tport = target, 443
                thost = h.strip("[]")

                if not proxy_ref.policy.allows_connect(thost, tport):
                    proxy_ref._record_audit("DENY_CONNECT", "CONNECT", f"https://{thost}:{tport}", 403, False)
                    self._send_text(403, f"Egress denied by policy for {thost}:{tport}\n")
                    return

                if not proxy_ref.policy.allow_private_targets and _is_private_or_reserved_host(
                    thost, resolve_fn=proxy_ref._resolve_fn
                ):
                    proxy_ref._record_audit("DENY_SSRF", "CONNECT", f"https://{thost}:{tport}", 403, False)
                    self._send_text(403, f"Private/reserved egress target blocked: {thost}\n")
                    return

                self.send_response(200, "Connection Established")
                self.end_headers()

                cert_path, key_path = proxy_ref.ca.get_leaf_cert_paths(thost)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
                try:
                    tls_sock = ctx.wrap_socket(self.connection, server_side=True)
                except ssl.SSLError:
                    return

                try:
                    proxy_ref._handle_mitm_tls_stream(tls_sock, thost, tport)
                finally:
                    self.close_connection = True
                    try:
                        tls_sock.close()
                    except OSError:
                        pass

            def _handle_plain_http(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                if not parsed.scheme or not parsed.hostname:
                    self._send_text(400, "Absolute proxy URI required\n")
                    return
                scheme = parsed.scheme.lower()
                if scheme not in ("http", "https"):
                    self._send_text(400, "Unsupported proxy scheme\n")
                    return
                thost = parsed.hostname.lower()
                tport = parsed.port or (443 if scheme == "https" else 80)
                req_path = parsed.path or "/"
                if parsed.query:
                    req_path = f"{req_path}?{parsed.query}"

                raw_headers = list(self.headers.items())
                nbytes, err = _parse_bounded_content_length(raw_headers)
                if err is not None:
                    self._send_text(err[0], err[1])
                    return
                body = self.rfile.read(nbytes) if nbytes > 0 else b""

                code, resp_hdrs, resp_body = proxy_ref._dispatch_upstream(
                    scheme, thost, tport, self.command, req_path, raw_headers, body
                )
                self.send_response(code)
                for k, v in resp_hdrs.items():
                    if k.lower() in ("transfer-encoding", "connection", "content-encoding", "content-length"):
                        continue
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp_body)

            do_GET = _handle_plain_http
            do_HEAD = _handle_plain_http
            do_POST = _handle_plain_http
            do_PUT = _handle_plain_http
            do_PATCH = _handle_plain_http
            do_DELETE = _handle_plain_http
            do_OPTIONS = _handle_plain_http

        self._server = _ThreadedHTTPServer((host, port), ProxyHandler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "AgentEgressProxy":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    @property
    def proxy_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def ca_cert_path(self) -> str:
        return self.ca.ca_cert_path

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        with self._stop_lock:
            if self._stopped:
                return
            self._stopped = True
        self._server.shutdown()
        self._server.server_close()
        self._client.close()
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _record_audit(
        self,
        action: str,
        method: str,
        url: str,
        status: int,
        credential_injected: bool,
    ) -> None:
        secrets = self.policy.collect_secret_values(self.host_env)
        entry = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "action": action,
            "method": method,
            "url": redact_secrets(url, secrets),
            "status": status,
            "credential_injected": credential_injected,
        }
        with self._audit_lock:
            self.audit_events.append(entry)
            if len(self.audit_events) > 1000:
                self.audit_events.pop(0)
            if self.audit_log_path:
                os.makedirs(os.path.dirname(os.path.abspath(self.audit_log_path)), exist_ok=True)
                with open(self.audit_log_path, "a", encoding="utf-8") as af:
                    af.write(json.dumps(entry) + "\n")

    def _dispatch_upstream(
        self,
        scheme: str,
        host: str,
        port: int,
        method: str,
        path: str,
        headers: Union[Sequence[Tuple[str, str]], Dict[str, str]],
        body: bytes,
    ) -> Tuple[int, Dict[str, str], bytes]:
        origin = _normalize_origin(scheme, host, port)
        full_url = f"{origin}{path}"
        header_pairs = _iter_header_pairs(headers)
        ioc_reason = self.policy.match_ioc_block(full_url, host, header_pairs)
        if ioc_reason is not None:
            self._record_audit("DENY_IOC", method, full_url, 403, False)
            return 403, {"Content-Type": "text/plain"}, f"Blocked by IOC denylist: {ioc_reason}\n".encode()

        rule = self.policy.match_request(scheme, host, port, method, path)
        if rule is None:
            self._record_audit("DENY", method, full_url, 403, False)
            return 403, {"Content-Type": "text/plain"}, f"Blocked by egress policy: {method} {origin}{path}\n".encode()

        # Reject duplicate target credential headers before substitution to prevent header confusion
        if rule.credential:
            cred_hdr_lower = rule.credential["header"].lower()
            cred_matches = [k for k, _ in header_pairs if k.lower() == cred_hdr_lower]
            if len(cred_matches) > 1:
                self._record_audit("DENY_MALFORMED_HEADERS", method, full_url, 400, False)
                return 400, {"Content-Type": "text/plain"}, b"Duplicate credential header rejected\n"

        validated_ips: Optional[List[str]] = None
        if not self.policy.allow_private_targets:
            try:
                validated_ips = resolve_public_host_ips(host, port, resolve_fn=self._resolve_fn)
            except SSRFBlockedError:
                self._record_audit("DENY_SSRF", method, full_url, 403, False)
                return 403, {"Content-Type": "text/plain"}, b"Blocked private/reserved destination\n"

        fwd_headers: Dict[str, str] = {}
        for k, v in header_pairs:
            if k.lower() not in (
                "proxy-connection",
                "proxy-authorization",
                "host",
                "content-length",
                "transfer-encoding",
                "connection",
            ):
                fwd_headers[k] = v
        fwd_headers, injected, cred_err = resolve_credential_substitution(
            fwd_headers, rule, host_env=self.host_env
        )
        if cred_err is not None:
            err_code, err_action, err_msg = cred_err
            self._record_audit(err_action, method, full_url, err_code, False)
            return err_code, {"Content-Type": "text/plain"}, err_msg.encode("utf-8")

        pin_ctx = (
            self._pinned_backend.pin_host(host, validated_ips)
            if validated_ips is not None
            else contextlib.nullcontext()
        )
        try:
            with pin_ctx, self._client.stream(method, full_url, headers=fwd_headers, content=body) as resp:
                declared_cl = resp.headers.get("content-length")
                if declared_cl is not None:
                    try:
                        if int(declared_cl.strip()) > self.max_response_bytes:
                            self._record_audit("DENY_RESPONSE_TOO_LARGE", method, full_url, 502, injected)
                            return (
                                502,
                                {"Content-Type": "text/plain"},
                                f"Upstream response exceeds maximum allowed size ({self.max_response_bytes} bytes)\n"
                                .encode(),
                            )
                    except ValueError:
                        pass

                buf = bytearray()
                for chunk in resp.iter_bytes():
                    buf.extend(chunk)
                    if len(buf) > self.max_response_bytes:
                        self._record_audit("DENY_RESPONSE_TOO_LARGE", method, full_url, 502, injected)
                        return (
                            502,
                            {"Content-Type": "text/plain"},
                            f"Upstream response exceeds maximum allowed size ({self.max_response_bytes} bytes)\n"
                            .encode(),
                        )

                status_code = resp.status_code
                resp_headers = dict(resp.headers)
                resp_body = bytes(buf)

            self._record_audit("ALLOW", method, full_url, status_code, injected)
            return status_code, resp_headers, resp_body
        except SSRFBlockedError:
            self._record_audit("DENY_SSRF", method, full_url, 403, False)
            return 403, {"Content-Type": "text/plain"}, b"Blocked private/reserved destination\n"
        except httpx.HTTPError as exc:
            secrets = self.policy.collect_secret_values(self.host_env)
            safe_msg = redact_secrets(str(exc), secrets)
            self._record_audit("UPSTREAM_ERROR", method, full_url, 502, injected)
            return 502, {"Content-Type": "text/plain"}, f"Upstream proxy error: {safe_msg}\n".encode()

    def _handle_mitm_tls_stream(self, tls_sock: ssl.SSLSocket, host: str, port: int) -> None:
        tls_sock.settimeout(self.client_timeout)
        rfile = tls_sock.makefile("rb")
        wfile = tls_sock.makefile("wb")
        try:
            req_line_raw = rfile.readline(MAX_HEADER_BYTES + 1)
            if not req_line_raw:
                return
            if len(req_line_raw) > MAX_HEADER_BYTES:
                err_raw = f"Request line exceeds {MAX_HEADER_BYTES} bytes\n".encode("utf-8")
                wfile.write(
                    f"HTTP/1.1 414 URI Too Long\r\nContent-Type: text/plain; charset=utf-8\r\n"
                    f"Content-Length: {len(err_raw)}\r\nConnection: close\r\n\r\n".encode("latin-1")
                )
                wfile.write(err_raw)
                wfile.flush()
                return
            req_line = req_line_raw.decode("latin-1")
            parts = req_line.strip().split(" ", 2)
            if len(parts) < 2:
                return
            method, path = parts[0].upper(), parts[1]

            raw_headers: List[Tuple[str, str]] = []
            total_header_bytes = len(req_line_raw)
            framing_err: Optional[Tuple[int, str]] = None
            while True:
                hline_raw = rfile.readline(MAX_HEADER_BYTES + 1)
                if not hline_raw:
                    break
                total_header_bytes += len(hline_raw)
                if total_header_bytes > MAX_HEADER_BYTES:
                    framing_err = (431, f"Request headers exceed maximum allowed size ({MAX_HEADER_BYTES} bytes)\n")
                    break
                hline = hline_raw.decode("latin-1")
                if hline in ("\r\n", "\n"):
                    break
                if ":" not in hline:
                    framing_err = (400, "Malformed HTTP header line rejected\n")
                    break
                if len(raw_headers) >= MAX_HEADER_COUNT:
                    framing_err = (431, f"Too many request headers (max {MAX_HEADER_COUNT})\n")
                    break
                k, v = hline.split(":", 1)
                raw_headers.append((k.strip(), v.strip()))

            if framing_err is not None:
                nbytes, err = 0, framing_err
            else:
                nbytes, err = _parse_bounded_content_length(raw_headers)
            if err is not None:
                err_code, err_msg = err
                err_raw = err_msg.encode("utf-8")
                reason = http.HTTPStatus(err_code).phrase if err_code in http.HTTPStatus._value2member_map_ else "Error"
                wfile.write(
                    f"HTTP/1.1 {err_code} {reason}\r\n"
                    f"Content-Type: text/plain; charset=utf-8\r\n"
                    f"Content-Length: {len(err_raw)}\r\n"
                    f"Connection: close\r\n\r\n".encode("latin-1")
                )
                wfile.write(err_raw)
                wfile.flush()
                return

            body = rfile.read(nbytes) if nbytes > 0 else b""
            if nbytes > 0 and len(body) < nbytes:
                err_raw = b"Incomplete request body\n"
                wfile.write(
                    f"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n"
                    f"Content-Length: {len(err_raw)}\r\nConnection: close\r\n\r\n".encode("latin-1")
                )
                wfile.write(err_raw)
                wfile.flush()
                return

            code, resp_hdrs, resp_body = self._dispatch_upstream(
                "https", host, port, method, path, raw_headers, body
            )
            reason = http.HTTPStatus(code).phrase if code in http.HTTPStatus._value2member_map_ else "OK"
            wfile.write(f"HTTP/1.1 {code} {reason}\r\n".encode("latin-1"))
            for k, v in resp_hdrs.items():
                if k.lower() in ("transfer-encoding", "connection", "content-encoding", "content-length"):
                    continue
                wfile.write(f"{k}: {v}\r\n".encode("latin-1"))
            wfile.write(f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode("latin-1"))
            wfile.write(resp_body)
            wfile.flush()
        except OSError:
            return
