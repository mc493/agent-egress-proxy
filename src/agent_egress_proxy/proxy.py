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
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import httpcore
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

MAX_LEAF_CACHE = 256
MAX_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB inbound request body safety cap
MAX_RESPONSE_BYTES = 25 * 1024 * 1024  # 25 MiB upstream response body safety cap
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BLOCKED_INTERNAL_SUFFIXES = (".localhost", ".local", ".internal")
_BLOCKED_INTERNAL_HOSTS = frozenset({"localhost", "localhost.localdomain", "metadata.google.internal"})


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

    Returns the normalized raw path (without query string) when safe, or
    ``None`` if the path attempts directory traversal or unsafe encoding.
    """
    raw_clean = path.split("?", 1)[0] or "/"
    if not raw_clean.startswith("/"):
        return None
    if "\x00" in raw_clean or "\\" in raw_clean:
        return None

    # Iteratively percent-decode to detect single- and double-encoded traversal
    # payloads (e.g. %2e%2e, %252e%252e, %5c, %00).
    decoded = raw_clean
    for _ in range(3):
        nxt = urllib.parse.unquote(decoded)
        if "\x00" in nxt or "\\" in nxt:
            return None
        for seg in nxt.split("/"):
            if seg in (".", ".."):
                return None
        if nxt == decoded:
            break
        decoded = nxt

    for seg in raw_clean.split("/"):
        if seg in (".", ".."):
            return None

    return decoded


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
    def pin_host(self, host: str, pinned_ip: str) -> Iterator[None]:
        """Pins ``host -> pinned_ip`` strictly for the current thread's upstream call."""
        norm = host.strip("[]").strip().lower().rstrip(".")
        prev = getattr(self._local, "pinned", None)
        merged = dict(prev) if prev else {}
        merged[norm] = pinned_ip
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
        pinned_map: Optional[Dict[str, str]] = getattr(self._local, "pinned", None)
        target_ip: Optional[str] = pinned_map.get(norm) if pinned_map else None

        if target_ip is not None:
            if "%" in target_ip:
                raise SSRFBlockedError(f"Blocked scoped pinned IP: {target_ip!r}")
            try:
                ip_obj = ipaddress.ip_address(target_ip)
            except ValueError as exc:
                raise SSRFBlockedError(f"Invalid pinned IP: {target_ip!r}") from exc
            if _is_private_or_reserved_ip(ip_obj):
                raise SSRFBlockedError(f"Pinned IP failed SSRF invariant: {target_ip!r}")
        else:
            validated_ips = resolve_public_host_ips(norm, port, resolve_fn=self._resolve_fn)
            target_ip = validated_ips[0]

        return self._inner.connect_tcp(
            target_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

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


def _parse_bounded_content_length(headers: Dict[str, str]) -> Tuple[int, Optional[Tuple[int, str]]]:
    """Parses Content-Length case-insensitively and enforces MAX_BODY_BYTES."""
    cl_val: Optional[str] = None
    has_transfer_encoding = False
    for k, v in headers.items():
        kl = k.lower()
        if kl == "content-length":
            if cl_val is not None:
                return 0, (400, "Duplicate Content-Length header rejected\n")
            cl_val = v.strip()
        elif kl == "transfer-encoding":
            has_transfer_encoding = True

    if cl_val is None:
        if has_transfer_encoding:
            return 0, (411, "Chunked request transfer encoding requires explicit Content-Length\n")
        return 0, None

    try:
        nbytes = int(cl_val)
    except ValueError:
        return 0, (400, "Malformed Content-Length header\n")
    if nbytes < 0:
        return 0, (400, "Negative Content-Length header rejected\n")
    if nbytes > MAX_BODY_BYTES:
        return 0, (413, f"Request body exceeds maximum allowed size ({MAX_BODY_BYTES} bytes)\n")
    return nbytes, None


class EgressRule:
    """Single allowlisted ``(origin, methods, path_prefixes, credential)`` rule."""

    def __init__(self, raw: Dict[str, Any]):
        if not isinstance(raw, dict):
            raise ValueError("Allow rule must be a JSON object")
        origin_raw = str(raw.get("origin", "")).strip()
        self.scheme, self.host, self.port = _parse_origin(origin_raw)
        self.origin = _normalize_origin(self.scheme, self.host, self.port)

        methods = raw.get("methods", ["GET"])
        if not isinstance(methods, list) or not methods:
            methods = ["GET"]
        self.methods = {str(m).upper().strip() for m in methods if str(m).strip()}

        prefixes = raw.get("path_prefixes", raw.get("pathPrefixes", []))
        if isinstance(prefixes, list):
            self.path_prefixes = [str(p) for p in prefixes if str(p)]
        else:
            self.path_prefixes = []

        cred = raw.get("credential")
        self.credential: Optional[Dict[str, str]] = None
        if isinstance(cred, dict) and cred.get("header") and (cred.get("secret_env") or cred.get("secretEnv")):
            self.credential = {
                "header": str(cred["header"]).strip(),
                "placeholder": str(cred.get("placeholder", "")),
                "secret_env": str(cred.get("secret_env") or cred.get("secretEnv")).strip(),
                "prefix": str(cred.get("prefix", "")),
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
                decoded_path.startswith(pfx) and raw_clean.startswith(pfx)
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
        cfg = config if isinstance(config, dict) else {}
        self.allow_private_targets = bool(cfg.get("allow_private_targets", allow_private_targets))
        self.rules: List[EgressRule] = []
        for raw_rule in cfg.get("allow", []):
            self.rules.append(EgressRule(raw_rule))

        raw_guest_env = cfg.get("guest_env", cfg.get("guestEnv", {}))
        self.guest_env: Dict[str, str] = (
            {str(k): str(v) for k, v in raw_guest_env.items()}
            if isinstance(raw_guest_env, dict)
            else {}
        )

        raw_strip_env = cfg.get("strip_env", cfg.get("stripEnv", []))
        self.strip_env: List[str] = (
            [str(k).strip() for k in raw_strip_env if str(k).strip()]
            if isinstance(raw_strip_env, list)
            else []
        )

        effective_ioc_path = cfg.get("ioc_path", ioc_path)
        iocs = _load_ioc_denylist(effective_ioc_path)
        self.blocked_url_prefixes: List[str] = sorted(
            set(iocs["url_prefixes"])
            | {str(u).strip().lower() for u in cfg.get("blocked_url_prefixes", []) if str(u).strip()}
        )
        self.blocked_hosts: set[str] = set(iocs["hosts"]) | {
            str(h).strip().lower() for h in cfg.get("blocked_hosts", []) if str(h).strip()
        }
        self.blocked_user_agents: set[str] = set(iocs["user_agents"]) | {
            str(ua).strip().lower() for ua in cfg.get("blocked_user_agents", []) if str(ua).strip()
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
        headers: Optional[Dict[str, str]] = None,
    ) -> Optional[str]:
        """Returns IOC match reason if destination or headers match a threat indicator."""
        clean_host = host.strip("[]").lower()
        if clean_host in self.blocked_hosts:
            return f"blocked_host:{clean_host}"
        clean_url = url.lower()
        for prefix in self.blocked_url_prefixes:
            if clean_url.startswith(prefix):
                return f"blocked_url_prefix:{prefix}"
        if headers and self.blocked_user_agents:
            for k, v in headers.items():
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


def substitute_credential_headers(
    headers: Dict[str, str],
    rule: EgressRule,
    host_env: Optional[Dict[str, str]] = None,
) -> Tuple[Dict[str, str], bool]:
    """Replaces a guest placeholder header value with the real host secret.

    Returns ``(updated_headers, injected_bool)``.
    """
    env = host_env if host_env is not None else os.environ
    updated = dict(headers)
    if not rule.credential:
        return updated, False

    target_hdr = rule.credential["header"]
    placeholder = rule.credential["placeholder"]
    secret_env = rule.credential["secret_env"]
    prefix = rule.credential["prefix"]

    secret_val = env.get(secret_env, "")
    if not secret_val:
        return updated, False

    matched_key = None
    for k in updated:
        if k.lower() == target_hdr.lower():
            matched_key = k
            break

    if matched_key is None:
        return updated, False

    guest_val = updated[matched_key]
    if placeholder and not hmac.compare_digest(guest_val.encode("utf-8"), placeholder.encode("utf-8")):
        # Support substring replacement when the header embeds a placeholder after a scheme prefix.
        if placeholder in guest_val:
            updated[matched_key] = guest_val.replace(placeholder, secret_val)
            return updated, True
        return updated, False

    if prefix and not secret_val.startswith(prefix):
        updated[matched_key] = f"{prefix}{secret_val}"
    else:
        updated[matched_key] = secret_val
    return updated, True


def build_sandbox_env(
    proxy_url: str,
    ca_cert_path: str,
    policy: EgressPolicy,
    base_env: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Builds a sanitized child environment for sandboxed agent execution.

    Strips sensitive host environment variables, injects proxy and ephemeral CA
    environment variables, and exposes only placeholder ``guest_env`` entries.
    """
    src = dict(base_env if base_env is not None else os.environ)
    strip_keys = set(SENSITIVE_HOST_ENV_KEYS) | set(policy.strip_env)
    for rule in policy.rules:
        if rule.credential:
            strip_keys.add(rule.credential["secret_env"])
    for key in strip_keys:
        src.pop(key, None)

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
            "NODE_EXTRA_CA_CERTS": ca_cert_path,
        }
    )
    src.update(policy.guest_env)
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
    ):
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer")
        self.policy = policy
        self.host = host
        self.host_env = dict(host_env) if host_env is not None else dict(os.environ)
        self.upstream_ca_file = upstream_ca_file
        self.audit_log_path = audit_log_path
        self.max_response_bytes = int(max_response_bytes)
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

                hdrs = {k: v for k, v in self.headers.items()}
                nbytes, err = _parse_bounded_content_length(hdrs)
                if err is not None:
                    self._send_text(err[0], err[1])
                    return
                body = self.rfile.read(nbytes) if nbytes > 0 else b""

                code, resp_hdrs, resp_body = proxy_ref._dispatch_upstream(
                    scheme, thost, tport, self.command, req_path, hdrs, body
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
        headers: Dict[str, str],
        body: bytes,
    ) -> Tuple[int, Dict[str, str], bytes]:
        origin = _normalize_origin(scheme, host, port)
        full_url = f"{origin}{path}"
        ioc_reason = self.policy.match_ioc_block(full_url, host, headers)
        if ioc_reason is not None:
            self._record_audit("DENY_IOC", method, full_url, 403, False)
            return 403, {"Content-Type": "text/plain"}, f"Blocked by IOC denylist: {ioc_reason}\n".encode()

        rule = self.policy.match_request(scheme, host, port, method, path)
        if rule is None:
            self._record_audit("DENY", method, full_url, 403, False)
            return 403, {"Content-Type": "text/plain"}, f"Blocked by egress policy: {method} {origin}{path}\n".encode()

        pinned_ip: Optional[str] = None
        if not self.policy.allow_private_targets:
            try:
                validated_ips = resolve_public_host_ips(host, port, resolve_fn=self._resolve_fn)
                pinned_ip = validated_ips[0]
            except SSRFBlockedError:
                self._record_audit("DENY_SSRF", method, full_url, 403, False)
                return 403, {"Content-Type": "text/plain"}, b"Blocked private/reserved destination\n"

        fwd_headers = {
            k: v
            for k, v in headers.items()
            if k.lower() not in ("proxy-connection", "proxy-authorization", "host", "content-length", "connection")
        }
        fwd_headers, injected = substitute_credential_headers(fwd_headers, rule, host_env=self.host_env)

        pin_ctx = (
            self._pinned_backend.pin_host(host, pinned_ip)
            if pinned_ip is not None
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
        rfile = tls_sock.makefile("rb")
        wfile = tls_sock.makefile("wb")
        try:
            req_line = rfile.readline(65536).decode("latin-1")
            if not req_line:
                return
            parts = req_line.strip().split(" ", 2)
            if len(parts) < 2:
                return
            method, path = parts[0].upper(), parts[1]

            headers: Dict[str, str] = {}
            while True:
                hline = rfile.readline(65536).decode("latin-1")
                if not hline or hline in ("\r\n", "\n"):
                    break
                if ":" in hline:
                    k, v = hline.split(":", 1)
                    headers[k.strip()] = v.strip()

            nbytes, err = _parse_bounded_content_length(headers)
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

            code, resp_hdrs, resp_body = self._dispatch_upstream(
                "https", host, port, method, path, headers, body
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
