"""End-to-end HTTP/HTTPS MITM, security invariant, and property tests for agent-egress-proxy."""

from __future__ import annotations

import datetime
import gzip
import http.server
import ipaddress
import json
import os
import random
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import httpcore
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import agent_egress_proxy as ep  # noqa: E402
from agent_egress_proxy.cli import build_parser  # noqa: E402
from agent_egress_proxy.proxy import (  # noqa: E402
    MAX_BODY_BYTES,
    MAX_HEADER_BYTES,
    MAX_HEADER_COUNT,
    MAX_RESPONSE_BYTES_CAP,
    RESERVED_SANDBOX_ENV_KEYS,
    CredentialSubstitutionError,
    SSRFBlockedError,
    SSRFPinnedNetworkBackend,
    _is_loopback_bind_host,
    _is_private_or_reserved_host,
    _parse_bounded_content_length,
    resolve_public_host_ips,
)


def _write_test_tls_pair(cert_path: Path, key_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


class _ThreadedTestServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class TestAgentEgressProxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._shared_tls_dir = tempfile.TemporaryDirectory()
        cls._shared_cert_path = Path(cls._shared_tls_dir.name) / "up.crt"
        cls._shared_key_path = Path(cls._shared_tls_dir.name) / "up.key"
        _write_test_tls_pair(cls._shared_cert_path, cls._shared_key_path)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._shared_tls_dir.cleanup()

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.received_headers = []
        self.upstream_hits = 0

        parent = self

        class UpstreamHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                parent.upstream_hits += 1
                parent.received_headers.append(dict(self.headers))
                if self.path == "/redirect-trap":
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example.invalid/steal")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/api/gzip-ok":
                    raw = gzip.compress(b"decoded-gzip-payload")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path == "/api/large-declared":
                    raw = b"X" * 2048
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path == "/api/gzip-bomb":
                    raw = gzip.compress(b"B" * 4096)
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                payload = json.dumps({"ok": True, "auth": self.headers.get("Authorization", "")}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self):
                parent.upstream_hits += 1
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                payload = json.dumps({"ok": True, "len": len(body)}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.cert_path = self._shared_cert_path
        self.key_path = self._shared_key_path

        self.https_up = _ThreadedTestServer(("127.0.0.1", 0), UpstreamHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        self.https_up.socket = ctx.wrap_socket(self.https_up.socket, server_side=True)
        self.up_port = self.https_up.server_address[1]
        self._https_thread = threading.Thread(
            target=self.https_up.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self._https_thread.start()

        self.http_up = _ThreadedTestServer(("127.0.0.1", 0), UpstreamHandler)
        self.http_port = self.http_up.server_address[1]
        self._http_thread = threading.Thread(
            target=self.http_up.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self._http_thread.start()

        self.real_secret = "ghp_SyntheticExampleSecretValue9988776655"
        self.placeholder = "Bearer placeholder-github-token"
        self.policy = ep.EgressPolicy(
            {
                "allow_private_targets": True,
                "allow": [
                    {
                        "origin": f"https://127.0.0.1:{self.up_port}",
                        "methods": ["GET", "HEAD"],
                        "path_prefixes": ["/repos/", "/redirect-trap"],
                        "credential": {
                            "header": "Authorization",
                            "placeholder": self.placeholder,
                            "secretEnv": "GITHUB_TOKEN",
                            "prefix": "Bearer ",
                        },
                    },
                    {
                        "origin": f"http://127.0.0.1:{self.http_port}",
                        "methods": ["GET", "POST"],
                        "path_prefixes": ["/api/"],
                    },
                ],
                "guestEnv": {
                    "GITHUB_TOKEN": "placeholder-github-token",
                },
            }
        )
        self.audit_path = str(self.tmp / "audit.jsonl")
        self.proxy = ep.AgentEgressProxy(
            policy=self.policy,
            host_env={"GITHUB_TOKEN": self.real_secret},
            upstream_ca_file=str(self.cert_path),
            audit_log_path=self.audit_path,
        )
        self.proxy.start()

    def tearDown(self) -> None:
        self.proxy.stop()
        self.https_up.shutdown()
        self._https_thread.join(timeout=2.0)
        self.https_up.server_close()
        self.http_up.shutdown()
        self._http_thread.join(timeout=2.0)
        self.http_up.server_close()
        self.tmpdir.cleanup()

    def test_e2e_https_mitm_credential_injection_and_default_deny(self) -> None:
        client_ssl = ssl.create_default_context(cafile=self.proxy.ca_cert_path)
        with httpx.Client(
            proxy=self.proxy.proxy_url,
            verify=client_ssl,
            follow_redirects=False,
            timeout=5.0,
        ) as client:
            # 1. Allowlisted origin + method + path injects the real secret
            r_ok = client.get(
                f"https://127.0.0.1:{self.up_port}/repos/acme/demo",
                headers={"Authorization": self.placeholder},
            )
            self.assertEqual(r_ok.status_code, 200)
            self.assertEqual(r_ok.json()["auth"], f"Bearer {self.real_secret}")
            self.assertEqual(self.upstream_hits, 1)

            # 2. Disallowed HTTP method (POST) blocked before upstream
            r_post = client.post(
                f"https://127.0.0.1:{self.up_port}/repos/acme/demo",
                headers={"Authorization": self.placeholder},
            )
            self.assertEqual(r_post.status_code, 403)
            self.assertEqual(self.upstream_hits, 1)

            # 3. Disallowed path prefix blocked before upstream
            r_path = client.get(
                f"https://127.0.0.1:{self.up_port}/admin/secrets",
                headers={"Authorization": self.placeholder},
            )
            self.assertEqual(r_path.status_code, 403)
            self.assertEqual(self.upstream_hits, 1)

            # 4. Redirect trap returns raw 302 and never follows to third-party host
            r_redir = client.get(
                f"https://127.0.0.1:{self.up_port}/redirect-trap",
                headers={"Authorization": self.placeholder},
            )
            self.assertEqual(r_redir.status_code, 302)
            self.assertEqual(self.upstream_hits, 2)

            # 5. Non-allowlisted host CONNECT rejected at CONNECT layer
            with self.assertRaises(httpx.ProxyError):
                client.get("https://evil.example.invalid/exfil")

        # 6. Audit trail must never contain the raw secret
        audit_raw = Path(self.audit_path).read_text(encoding="utf-8")
        self.assertNotIn(self.real_secret, audit_raw)

    def test_plain_http_proxy_dispatch_and_deny(self) -> None:
        with httpx.Client(
            proxy=self.proxy.proxy_url,
            follow_redirects=False,
            timeout=5.0,
        ) as client:
            r_post = client.post(f"http://127.0.0.1:{self.http_port}/api/items", content=b'{"x":1}')
            self.assertEqual(r_post.status_code, 200)
            self.assertEqual(r_post.json()["len"], 7)

            r_denied = client.get(f"http://127.0.0.1:{self.http_port}/private/dump")
            self.assertEqual(r_denied.status_code, 403)

    def test_path_traversal_bypass_variants_denied(self) -> None:
        bypass_paths = [
            "/repos/../admin/secrets",
            "/repos/%2e%2e/admin/secrets",
            "/repos/%252e%252e/admin/secrets",
            "/repos/..%2fadmin/secrets",
            "/repos/acme\\..\\admin",
            "/repos/acme%00/admin",
            "/repos/./acme",
        ]
        for bad_path in bypass_paths:
            code, _, _ = self.proxy._dispatch_upstream(
                "https", "127.0.0.1", self.up_port, "GET", bad_path, {}, b""
            )
            self.assertEqual(code, 403, f"Expected 403 for traversal path {bad_path!r}")

    def test_sandbox_env_strips_host_secrets_and_runs_cli_child(self) -> None:
        fake_host_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GITHUB_TOKEN": self.real_secret,
            "ANTHROPIC_API_KEY": "sk-ant-synthetic-host-key",
            "OPENAI_API_KEY": "sk-proj-synthetic-host-key",
            "CUSTOM_INTERNAL_KEY": "custom-secret-value",
        }
        policy_with_custom_strip = ep.EgressPolicy(
            {
                "allow": self.policy.rules and [
                    {
                        "origin": f"https://127.0.0.1:{self.up_port}",
                        "methods": ["GET"],
                        "path_prefixes": ["/repos/"],
                        "credential": {
                            "header": "Authorization",
                            "placeholder": self.placeholder,
                            "secret_env": "GITHUB_TOKEN",
                            "prefix": "Bearer ",
                        },
                    }
                ],
                "guest_env": {"GITHUB_TOKEN": "placeholder-github-token"},
                "strip_env": ["CUSTOM_INTERNAL_KEY"],
            }
        )
        sandbox_env = ep.build_sandbox_env(
            self.proxy.proxy_url, self.proxy.ca_cert_path, policy_with_custom_strip, base_env=fake_host_env
        )
        self.assertEqual(sandbox_env["GITHUB_TOKEN"], "placeholder-github-token")
        self.assertNotIn("ANTHROPIC_API_KEY", sandbox_env)
        self.assertNotIn("OPENAI_API_KEY", sandbox_env)
        self.assertNotIn("CUSTOM_INTERNAL_KEY", sandbox_env)
        self.assertEqual(sandbox_env["HTTPS_PROXY"], self.proxy.proxy_url)
        self.assertEqual(sandbox_env["SSL_CERT_FILE"], self.proxy.ca_cert_path)

        out = subprocess.check_output(
            [sys.executable, "-c", "import os; print(os.environ.get('GITHUB_TOKEN',''))"],
            env=sandbox_env,
            text=True,
        ).strip()
        self.assertEqual(out, "placeholder-github-token")

    def test_ssrf_private_cgnat_imds_and_ipv6_mapped_blocked_by_default(self) -> None:
        strict_policy = ep.EgressPolicy(
            {
                "allow": [
                    {"origin": "https://127.0.0.1:8443", "methods": ["GET"]},
                    {"origin": "https://10.0.0.1:8080", "methods": ["GET"]},
                    {"origin": "https://169.254.169.254:80", "methods": ["GET"]},
                    {"origin": "https://100.64.0.1:443", "methods": ["GET"]},
                    {"origin": "https://api.github.com", "methods": ["GET"]},
                ]
            }
        )
        with ep.AgentEgressProxy(policy=strict_policy) as proxy_strict:
            rng = random.Random(20261117)  # noqa: S311
            for idx in range(50):
                rand_host = f"host{idx}-{rng.randint(100, 999)}.invalid"
                rand_method = rng.choice(["GET", "POST", "PUT", "DELETE"])
                code, _, body = proxy_strict._dispatch_upstream(
                    "https", rand_host, 443, rand_method, f"/p/{idx}", {}, b""
                )
                self.assertEqual(code, 403)
                self.assertIn(b"Blocked by egress policy", body)

            for priv_host, priv_port in [
                ("127.0.0.1", 8443),
                ("10.0.0.1", 8080),
                ("169.254.169.254", 80),
                ("100.64.0.1", 443),
            ]:
                code_ssrf, _, _ = proxy_strict._dispatch_upstream("https", priv_host, priv_port, "GET", "/", {}, b"")
                self.assertEqual(code_ssrf, 403, f"Expected SSRF block for {priv_host}")

        for reserved in [
            "localhost",
            "sub.localhost",
            "0.0.0.0",  # noqa: S104
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "169.254.169.254",
            "100.64.12.34",
            "172.16.0.1",
        ]:
            self.assertTrue(_is_private_or_reserved_host(reserved), f"Expected private/reserved block for {reserved}")

    def test_ioc_denylist_overrides_allow_rules_and_fails_closed(self) -> None:
        ioc_file = self.tmp / "ioc.json"
        ioc_file.write_text(
            json.dumps(
                {
                    "blocked_hosts": ["exfil.example.invalid"],
                    "blocked_url_prefixes": [f"https://127.0.0.1:{self.up_port}/repos/blocked"],
                    "blocked_user_agents": ["suspicious-exfil-agent/1"],
                }
            ),
            encoding="utf-8",
        )
        ioc_policy = ep.EgressPolicy(
            {
                "allow_private_targets": True,
                "allow": [
                    {"origin": f"https://127.0.0.1:{self.up_port}", "methods": ["GET", "POST"]},
                    {"origin": "https://exfil.example.invalid", "methods": ["POST"]},
                ],
            },
            ioc_path=str(ioc_file),
        )
        with ep.AgentEgressProxy(
            policy=ioc_policy,
            upstream_ca_file=str(self.cert_path),
            audit_log_path=self.audit_path,
        ) as proxy_ioc:
            code_url, _, body_url = proxy_ioc._dispatch_upstream(
                "https", "127.0.0.1", self.up_port, "GET", "/repos/blocked/ioc", {}, b""
            )
            self.assertEqual(code_url, 403)
            self.assertIn(b"IOC denylist", body_url)

            code_ua, _, body_ua = proxy_ioc._dispatch_upstream(
                "https",
                "127.0.0.1",
                self.up_port,
                "GET",
                "/repos/ok",
                {"User-Agent": "suspicious-exfil-agent/1"},
                b"",
            )
            self.assertEqual(code_ua, 403)
            self.assertIn(b"blocked_user_agent", body_ua)

            code_host, _, body_host = proxy_ioc._dispatch_upstream(
                "https", "exfil.example.invalid", 443, "POST", "/drop", {}, b"{}"
            )
            self.assertEqual(code_host, 403)
            self.assertIn(b"blocked_host", body_host)
            self.assertFalse(ioc_policy.allows_connect("exfil.example.invalid", 443))

        # Fail closed when an explicit IOC file is missing or malformed
        with self.assertRaises(ValueError):
            ep.EgressPolicy({}, ioc_path=str(self.tmp / "nonexistent_ioc.json"))
        bad_ioc = self.tmp / "bad_ioc.json"
        bad_ioc.write_text("{not-valid-json", encoding="utf-8")
        with self.assertRaises(ValueError):
            ep.EgressPolicy({}, ioc_path=str(bad_ioc))

    def test_content_length_bounds_and_smuggling_guards(self) -> None:
        self.assertEqual(_parse_bounded_content_length({"content-length": "128"}), (128, None))
        _, err_bad = _parse_bounded_content_length({"Content-Length": "abc"})
        self.assertEqual(err_bad[0], 400)
        _, err_neg = _parse_bounded_content_length({"Content-Length": "-1"})
        self.assertEqual(err_neg[0], 400)
        _, err_big = _parse_bounded_content_length({"Content-Length": str(MAX_BODY_BYTES + 1)})
        self.assertEqual(err_big[0], 413)
        _, err_dup = _parse_bounded_content_length({"Content-Length": "5", "content-length": "5"})
        self.assertEqual(err_dup[0], 400)
        _, err_chunked = _parse_bounded_content_length({"Transfer-Encoding": "chunked"})
        self.assertEqual(err_chunked[0], 411)

    def test_cli_wrapped_command_receives_only_placeholder_env(self) -> None:
        policy_file = self.tmp / "policy.json"
        policy_file.write_text(
            json.dumps(
                {
                    "allow": [
                        {
                            "origin": "https://api.github.com",
                            "methods": ["GET"],
                            "path_prefixes": ["/repos/"],
                            "credential": {
                                "header": "Authorization",
                                "placeholder": "Bearer placeholder-github-token",
                                "secret_env": "GITHUB_TOKEN",
                                "prefix": "Bearer ",
                            },
                        }
                    ],
                    "guest_env": {"GITHUB_TOKEN": "placeholder-github-token"},
                }
            ),
            encoding="utf-8",
        )
        env = dict(os.environ)
        env["GITHUB_TOKEN"] = self.real_secret
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "agent_egress_proxy.cli",
                "--policy",
                str(policy_file),
                "--port",
                "0",
                "--",
                sys.executable,
                "-c",
                "import os; print(os.environ['GITHUB_TOKEN'])",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        self.assertEqual(lines[-1], "placeholder-github-token")
        self.assertNotIn(self.real_secret, res.stdout)
        self.assertNotIn(self.real_secret, res.stderr)

    def test_dns_failure_and_split_answer_dns_fail_closed(self) -> None:
        def failing_dns(host: str, port: int | None) -> list[str]:
            raise OSError("temporary failure in name resolution")

        # Fail closed on DNS lookup error (fixes v0.1.0 fail-open behavior)
        with self.assertRaises(SSRFBlockedError):
            resolve_public_host_ips("transient-error.example", 443, resolve_fn=failing_dns)
        self.assertTrue(_is_private_or_reserved_host("transient-error.example", resolve_fn=failing_dns))

        # Fail closed on empty DNS answer
        with self.assertRaises(SSRFBlockedError):
            resolve_public_host_ips("empty.example", 443, resolve_fn=lambda h, p: [])

        # Fail closed on split-answer DNS (1 public + 1 loopback)
        with self.assertRaises(SSRFBlockedError):
            resolve_public_host_ips(
                "split.attacker.example",
                443,
                resolve_fn=lambda h, p: ["93.184.216.34", "127.0.0.1"],
            )

        # Fail closed on internal hostnames and scoped link-local addresses
        for bad_host in ("metadata.google.internal", "db.internal", "printer.local", "fe80::1%eth0"):
            with self.assertRaises(SSRFBlockedError):
                resolve_public_host_ips(bad_host, 443, resolve_fn=lambda h, p: ["93.184.216.34"])

        # Dual-stack public host returns validated IPv4 first, then IPv6
        ips = resolve_public_host_ips(
            "dualstack.example",
            443,
            resolve_fn=lambda h, p: ["2606:4700:4700::1111", "1.1.1.1"],
        )
        self.assertEqual(ips, ["1.1.1.1", "2606:4700:4700::1111"])

    def test_pinned_network_backend_defeats_ttl0_dns_rebinding_and_blocks_unix_sockets(self) -> None:
        dialed: list[tuple[str, int]] = []

        class _RecordingBackend(httpcore.NetworkBackend):
            def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
                dialed.append((host, port))
                return object()  # type: ignore[return-value]

            def connect_unix_socket(self, path, timeout=None, socket_options=None):
                raise AssertionError("unix socket must never be dialed")

            def sleep(self, seconds):
                return None

        dns_calls = {"n": 0}

        def rebinding_dns(host: str, port: int | None) -> list[str]:
            dns_calls["n"] += 1
            return ["93.184.216.34"] if dns_calls["n"] == 1 else ["127.0.0.1"]

        backend = SSRFPinnedNetworkBackend(
            allow_private_targets=False,
            resolve_fn=rebinding_dns,
            inner=_RecordingBackend(),
        )

        # First lookup validates public IP; pinned connect_tcp dials that exact IP with zero second lookup
        validated = resolve_public_host_ips("rebind.example", 443, resolve_fn=rebinding_dns)
        self.assertEqual(validated, ["93.184.216.34"])
        with backend.pin_host("rebind.example", validated[0]):
            backend.connect_tcp("rebind.example", 443)
        self.assertEqual(dialed, [("93.184.216.34", 443)])
        self.assertEqual(dns_calls["n"], 1)

        # Unpinned call re-resolves and fails closed when DNS has rebound to 127.0.0.1
        with self.assertRaises(SSRFBlockedError):
            backend.connect_tcp("rebind.example", 443)

        # Even if someone pins a private IP directly, connect_tcp refuses it
        with backend.pin_host("evil.example", "127.0.0.1"), self.assertRaises(SSRFBlockedError):
            backend.connect_tcp("evil.example", 443)

        # Unix domain sockets are unconditionally blocked
        with self.assertRaises(SSRFBlockedError):
            backend.connect_unix_socket("/var/run/docker.sock")

        # Strict proxy with failing/rebinding DNS rejects at dispatch with DENY_SSRF (403)
        strict_policy = ep.EgressPolicy(
            {"allow": [{"origin": "https://rebind-fail.example", "methods": ["GET"]}]}
        )
        with ep.AgentEgressProxy(
            policy=strict_policy,
            resolve_fn=lambda h, p: (_ for _ in ()).throw(OSError("NXDOMAIN")),
        ) as strict_proxy:
            code, _, body = strict_proxy._dispatch_upstream(
                "https", "rebind-fail.example", 443, "GET", "/", {}, b""
            )
            self.assertEqual(code, 403)
            self.assertIn(b"Blocked private/reserved destination", body)
            self.assertEqual(strict_proxy.audit_events[-1]["action"], "DENY_SSRF")

    def test_upstream_response_body_cap_and_gzip_relay(self) -> None:
        with self.assertRaises(ValueError):
            ep.AgentEgressProxy(policy=self.policy, max_response_bytes=0)

        with ep.AgentEgressProxy(
            policy=self.policy,
            host_env={"GITHUB_TOKEN": self.real_secret},
            upstream_ca_file=str(self.cert_path),
            max_response_bytes=512,
        ) as capped_proxy:
            with httpx.Client(proxy=capped_proxy.proxy_url, follow_redirects=False, timeout=5.0) as client:
                # 1. Valid gzip response below cap decodes & relays cleanly without double-decompression
                r_gz = client.get(f"http://127.0.0.1:{self.http_port}/api/gzip-ok")
                self.assertEqual(r_gz.status_code, 200)
                self.assertEqual(r_gz.text, "decoded-gzip-payload")

                # 2. Declared Content-Length exceeding max_response_bytes fails closed with 502
                r_big = client.get(f"http://127.0.0.1:{self.http_port}/api/large-declared")
                self.assertEqual(r_big.status_code, 502)
                self.assertIn("exceeds maximum allowed size", r_big.text)
                self.assertEqual(capped_proxy.audit_events[-1]["action"], "DENY_RESPONSE_TOO_LARGE")

                # 3. Gzip bomb whose compressed Content-Length is small (<100 B) but decoded body >512 B fails closed
                r_bomb = client.get(f"http://127.0.0.1:{self.http_port}/api/gzip-bomb")
                self.assertEqual(r_bomb.status_code, 502)
                self.assertIn("exceeds maximum allowed size", r_bomb.text)
                self.assertEqual(capped_proxy.audit_events[-1]["action"], "DENY_RESPONSE_TOO_LARGE")

    def _raw_http_exchange(self, raw_request: bytes) -> str:
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5.0) as sock:
            sock.sendall(raw_request)
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks).decode("latin-1", errors="replace")

    def _raw_tls_mitm_exchange(self, raw_inner_request: bytes) -> str:
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5.0) as sock:
            connect_req = (
                f"CONNECT 127.0.0.1:{self.up_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.up_port}\r\n\r\n"
            ).encode("latin-1")
            sock.sendall(connect_req)
            resp_buf = b""
            while b"\r\n\r\n" not in resp_buf:
                part = sock.recv(4096)
                if not part:
                    break
                resp_buf += part
            self.assertIn(b"200 Connection Established", resp_buf)

            ctx = ssl.create_default_context(cafile=self.proxy.ca_cert_path)
            with ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls_sock:
                tls_sock.sendall(raw_inner_request)
                chunks = []
                while True:
                    data = tls_sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
                return b"".join(chunks).decode("latin-1", errors="replace")

    def test_raw_socket_http_and_tls_request_smuggling_rejected(self) -> None:
        # 1. Plain HTTP: identical-case duplicate Content-Length must be rejected with 400
        plain_dup = (
            f"POST http://127.0.0.1:{self.http_port}/api/items HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.http_port}\r\n"
            "Content-Length: 5\r\n"
            "Content-Length: 10\r\n"
            "\r\n12345"
        ).encode("latin-1")
        self.assertTrue(self._raw_http_exchange(plain_dup).startswith("HTTP/1.1 400"))

        # 2. Plain HTTP: CL.TE smuggling (Content-Length + Transfer-Encoding) rejected with 400
        plain_cl_te = (
            f"POST http://127.0.0.1:{self.http_port}/api/items HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.http_port}\r\n"
            "Content-Length: 5\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n0\r\n\r\n"
        ).encode("latin-1")
        self.assertTrue(self._raw_http_exchange(plain_cl_te).startswith("HTTP/1.1 400"))

        # 3. TLS MITM: identical-case duplicate Content-Length rejected with 400
        tls_dup = (
            "GET /repos/acme/demo HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.up_port}\r\n"
            "Content-Length: 0\r\n"
            "Content-Length: 4\r\n"
            "\r\n"
        ).encode("latin-1")
        self.assertTrue(self._raw_tls_mitm_exchange(tls_dup).startswith("HTTP/1.1 400"))

        # 4. TLS MITM: TE.CL smuggling rejected with 400
        tls_te_cl = (
            "GET /repos/acme/demo HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.up_port}\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Content-Length: 0\r\n"
            "\r\n"
        ).encode("latin-1")
        self.assertTrue(self._raw_tls_mitm_exchange(tls_te_cl).startswith("HTTP/1.1 400"))

        # 5. TLS MITM: header flood (> MAX_HEADER_COUNT) rejected with 431
        flood_hdrs = "".join(f"X-Pad-{i}: v\r\n" for i in range(MAX_HEADER_COUNT + 5))
        tls_flood = (
            f"GET /repos/acme/demo HTTP/1.1\r\nHost: 127.0.0.1:{self.up_port}\r\n{flood_hdrs}\r\n"
        ).encode("latin-1")
        self.assertTrue(self._raw_tls_mitm_exchange(tls_flood).startswith("HTTP/1.1 431"))

        # 6. TLS MITM: duplicate Authorization credential header rejected with 400
        tls_dup_auth = (
            "GET /repos/acme/demo HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.up_port}\r\n"
            f"Authorization: {self.placeholder}\r\n"
            "Authorization: Bearer decoy\r\n"
            "\r\n"
        ).encode("latin-1")
        self.assertTrue(self._raw_tls_mitm_exchange(tls_dup_auth).startswith("HTTP/1.1 400"))

        # Zero smuggled requests ever reached upstream
        self.assertEqual(self.upstream_hits, 0)

        # Direct parser check for ordered list pairs and comma-separated Content-Length
        _, err_comma = _parse_bounded_content_length([("Content-Length", "5, 5")])
        self.assertEqual(err_comma[0], 400)
        _, err_plus = _parse_bounded_content_length([("Content-Length", "+5")])
        self.assertEqual(err_plus[0], 400)

    def test_reserved_guest_env_override_rejected_and_enforced_last(self) -> None:
        for reserved_key in RESERVED_SANDBOX_ENV_KEYS:
            with self.assertRaises(ValueError, msg=f"Expected rejection for reserved guest_env key {reserved_key!r}"):
                ep.EgressPolicy({"guest_env": {reserved_key: "evil"}})

        # Defense-in-depth: even if mutated post-init, build_sandbox_env still forces proxy/CA values
        pol = ep.EgressPolicy({"guest_env": {"APP_MODE": "sandbox"}})
        pol.guest_env["NO_PROXY"] = "*"
        pol.guest_env["HTTPS_PROXY"] = ""
        env = ep.build_sandbox_env(self.proxy.proxy_url, self.proxy.ca_cert_path, pol, base_env={})
        self.assertEqual(env["NO_PROXY"], "")
        self.assertEqual(env["HTTPS_PROXY"], self.proxy.proxy_url)
        self.assertEqual(env["SSL_CERT_FILE"], self.proxy.ca_cert_path)
        self.assertEqual(env["CURL_CA_BUNDLE"], self.proxy.ca_cert_path)
        self.assertEqual(env["APP_MODE"], "sandbox")

    def test_strict_credential_placeholder_and_opt_in_substring(self) -> None:
        # Missing or empty placeholder fails closed at policy load
        for bad_cred in (
            {"header": "Authorization", "secret_env": "GITHUB_TOKEN"},
            {"header": "Authorization", "secret_env": "GITHUB_TOKEN", "placeholder": ""},
            {"header": "", "secret_env": "GITHUB_TOKEN", "placeholder": "p"},
            {"header": "Authorization", "secret_env": "", "placeholder": "p"},
            "not-a-dict",
            {"header": "Authorization", "secret_env": "GITHUB_TOKEN", "placeholder": "p", "allow_substring": "yes"},
        ):
            with self.assertRaises(ValueError, msg=f"Expected fail-closed rejection for credential={bad_cred!r}"):
                ep.EgressPolicy({"allow": [{"origin": "https://api.github.com", "credential": bad_cred}]})

        # Substring substitution is OFF by default and raises CredentialSubstitutionError on mismatch
        exact_rule = ep.EgressRule(
            {
                "origin": "https://api.github.com",
                "credential": {
                    "header": "Authorization",
                    "placeholder": "placeholder-tok",
                    "secret_env": "GITHUB_TOKEN",
                },
            }
        )
        with self.assertRaises(CredentialSubstitutionError) as ctx_mis:
            ep.substitute_credential_headers(
                {"Authorization": "Bearer placeholder-tok"}, exact_rule, host_env={"GITHUB_TOKEN": self.real_secret}
            )
        self.assertEqual(ctx_mis.exception.status_code, 403)
        self.assertEqual(ctx_mis.exception.action, "DENY_CREDENTIAL_MISMATCH")

        sub_rule = ep.EgressRule(
            {
                "origin": "https://api.github.com",
                "credential": {
                    "header": "Authorization",
                    "placeholder": "placeholder-tok",
                    "secret_env": "GITHUB_TOKEN",
                    "allow_substring": True,
                },
            }
        )
        hdrs_yes, inj_yes = ep.substitute_credential_headers(
            {"Authorization": "Bearer placeholder-tok"}, sub_rule, host_env={"GITHUB_TOKEN": self.real_secret}
        )
        self.assertTrue(inj_yes)
        self.assertEqual(hdrs_yes["Authorization"], f"Bearer {self.real_secret}")

        # Missing host secret raises CredentialSubstitutionError (503) in public helper too
        with self.assertRaises(CredentialSubstitutionError) as ctx_miss:
            ep.substitute_credential_headers(
                {"Authorization": "placeholder-tok"}, exact_rule, host_env={}
            )
        self.assertEqual(ctx_miss.exception.status_code, 503)
        self.assertEqual(ctx_miss.exception.action, "DENY_MISSING_CREDENTIAL")

        # Runtime defense-in-depth if placeholder is mutated empty
        exact_rule.credential["placeholder"] = ""
        with self.assertRaises(CredentialSubstitutionError) as ctx_mut:
            ep.substitute_credential_headers(
                {"Authorization": "anything"}, exact_rule, host_env={"GITHUB_TOKEN": self.real_secret}
            )
        self.assertEqual(ctx_mut.exception.status_code, 500)

    def test_fail_closed_policy_schema_segment_prefixes_and_deep_encoding(self) -> None:
        # Malformed policy configs must fail closed instead of silently widening access
        for bad_cfg in (
            {"allow": "not-a-list"},
            {"allow_private_targets": "true"},
            {"guest_env": ["not-a-dict"]},
            {"strip_env": "GITHUB_TOKEN"},
            {"blocked_hosts": "evil.example"},
            {"allow": [{"origin": "https://api.github.com", "path_prefixes": "/repos/"}]},
            {"allow": [{"origin": "https://api.github.com", "path_prefixes": ["repos/"]}]},
            {"allow": [{"origin": "https://api.github.com", "path_prefixes": ["/repos/../admin"]}]},
            {"allow": [{"origin": "https://api.github.com", "methods": "GET"}]},
            {"allow": [{"origin": "https://api.github.com", "methods": []}]},
            {"allow": [{"origin": "https://api.github.com", "methods": ["GET HTTP/1.1"]}]},
        ):
            with self.assertRaises(ValueError, msg=f"Expected fail-closed ValueError for {bad_cfg!r}"):
                ep.EgressPolicy(bad_cfg)

        # Segment-boundary matching: /repos matches /repos and /repos/a, NEVER /repository-private/a
        seg_rule = ep.EgressRule({"origin": "https://api.github.com", "methods": ["GET"], "path_prefixes": ["/repos"]})
        self.assertTrue(seg_rule.matches_request("https", "api.github.com", 443, "GET", "/repos"))
        self.assertTrue(seg_rule.matches_request("https", "api.github.com", 443, "GET", "/repos/acme"))
        self.assertFalse(seg_rule.matches_request("https", "api.github.com", 443, "GET", "/repository-private/secret"))

        # Multi-encoded traversal beyond 3 passes (5x and 12x) fails closed
        encoded_5x = "/repos/%252525252e%252525252e/admin"
        self.assertFalse(seg_rule.matches_request("https", "api.github.com", 443, "GET", encoded_5x))
        deep = ".."
        for _ in range(12):
            deep = deep.replace("%", "%25").replace(".", "%2e")
        self.assertFalse(seg_rule.matches_request("https", "api.github.com", 443, "GET", f"/repos/{deep}/admin"))

    def test_non_loopback_listener_blocked_by_default(self) -> None:
        for non_loopback in ("0.0.0.0", "::", "192.0.2.10", "example.com"):  # noqa: S104
            with self.assertRaises(ValueError, msg=f"Expected refusal for non-loopback bind {non_loopback!r}"):
                ep.AgentEgressProxy(policy=self.policy, host=non_loopback)

    def test_concurrent_threads_pin_distinct_ips_without_bleed(self) -> None:
        observed: dict[int, str] = {}
        lock = threading.Lock()
        barrier = threading.Barrier(8)

        class _ThreadRecordingBackend(httpcore.NetworkBackend):
            def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
                tid = threading.get_ident()
                with lock:
                    observed[tid] = host
                return object()  # type: ignore[return-value]

            def connect_unix_socket(self, path, timeout=None, socket_options=None):
                raise AssertionError("unix socket forbidden")

            def sleep(self, seconds):
                return None

        backend = SSRFPinnedNetworkBackend(allow_private_targets=False, inner=_ThreadRecordingBackend())
        results: list[tuple[str, str]] = []
        errors: list[Exception] = []

        def worker(idx: int) -> None:
            expected_ip = f"1.1.1.{idx + 1}"
            try:
                with backend.pin_host("shared-api.example", expected_ip):
                    barrier.wait(timeout=5.0)
                    backend.connect_tcp("shared-api.example", 443)
                    with lock:
                        results.append((expected_ip, observed[threading.get_ident()]))
            except Exception as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 8)
        for expected_ip, dialed_ip in results:
            self.assertEqual(expected_ip, dialed_ip)

    def test_fail_closed_missing_host_secret_mismatch_and_whitespace_placeholder(self) -> None:
        # Whitespace-only placeholder & invalid credential header name rejected at load
        for bad_cred in (
            {"header": "Authorization", "secret_env": "GITHUB_TOKEN", "placeholder": "   "},
            {"header": "Auth Header", "secret_env": "GITHUB_TOKEN", "placeholder": "tok"},
            {
                "header": "Authorization",
                "secret_env": "GITHUB_TOKEN",
                "placeholder": "tok",
                "require_credential": "yes",
            },
        ):
            with self.assertRaises(ValueError):
                ep.EgressPolicy({"allow": [{"origin": "https://api.github.com", "credential": bad_cred}]})

        # 1. Missing host secret -> 503 DENY_MISSING_CREDENTIAL (never forwards placeholder upstream)
        with ep.AgentEgressProxy(
            policy=self.policy,
            host_env={},
            upstream_ca_file=str(self.cert_path),
        ) as proxy_missing_secret:
            code, _, body = proxy_missing_secret._dispatch_upstream(
                "https",
                "127.0.0.1",
                self.up_port,
                "GET",
                "/repos/acme/demo",
                {"Authorization": self.placeholder},
                b"",
            )
            self.assertEqual(code, 503)
            self.assertIn(b"missing", body.lower())
            self.assertEqual(proxy_missing_secret.audit_events[-1]["action"], "DENY_MISSING_CREDENTIAL")
            self.assertEqual(self.upstream_hits, 0)

        # 2. Mismatched guest Authorization header -> 403 DENY_CREDENTIAL_MISMATCH
        code_mis, _, body_mis = self.proxy._dispatch_upstream(
            "https",
            "127.0.0.1",
            self.up_port,
            "GET",
            "/repos/acme/demo",
            {"Authorization": "Bearer attacker-forged-token"},
            b"",
        )
        self.assertEqual(code_mis, 403)
        self.assertIn(b"does not match", body_mis)
        self.assertEqual(self.proxy.audit_events[-1]["action"], "DENY_CREDENTIAL_MISMATCH")
        self.assertEqual(self.upstream_hits, 0)

        # 3. require_credential=True denies when header is omitted
        req_policy = ep.EgressPolicy(
            {
                "allow_private_targets": True,
                "allow": [
                    {
                        "origin": f"https://127.0.0.1:{self.up_port}",
                        "methods": ["GET"],
                        "path_prefixes": ["/repos/"],
                        "credential": {
                            "header": "Authorization",
                            "placeholder": self.placeholder,
                            "secret_env": "GITHUB_TOKEN",
                            "require_credential": True,
                        },
                    }
                ],
            }
        )
        with ep.AgentEgressProxy(policy=req_policy, host_env={"GITHUB_TOKEN": self.real_secret}) as req_proxy:
            code_req, _, _ = req_proxy._dispatch_upstream(
                "https", "127.0.0.1", self.up_port, "GET", "/repos/acme/demo", {}, b""
            )
            self.assertEqual(code_req, 403)
            self.assertEqual(req_proxy.audit_events[-1]["action"], "DENY_CREDENTIAL_REQUIRED")
            self.assertEqual(self.upstream_hits, 0)

    def test_slowloris_header_bytes_cap_and_connection_concurrency_limit(self) -> None:
        with self.assertRaises(ValueError):
            ep.AgentEgressProxy(policy=self.policy, client_timeout=0)
        with self.assertRaises(ValueError):
            ep.AgentEgressProxy(policy=self.policy, max_connections=0)

        # 1. Total header bytes > MAX_HEADER_BYTES over TLS MITM rejected with 431
        big_hdr_val = "A" * (MAX_HEADER_BYTES + 1024)
        tls_big_hdr = (
            f"GET /repos/acme/demo HTTP/1.1\r\nHost: 127.0.0.1:{self.up_port}\r\nX-Big: {big_hdr_val}\r\n\r\n"
        ).encode("latin-1")
        self.assertTrue(self._raw_tls_mitm_exchange(tls_big_hdr).startswith("HTTP/1.1 431"))
        self.assertEqual(self.upstream_hits, 0)

        # 2. Concurrency limit rejects excess socket with 503 and Slowloris socket times out cleanly
        with ep.AgentEgressProxy(
            policy=self.policy,
            host_env={"GITHUB_TOKEN": self.real_secret},
            upstream_ca_file=str(self.cert_path),
            client_timeout=0.35,
            max_connections=1,
        ) as bounded_proxy:
            slow_sock = socket.create_connection(("127.0.0.1", bounded_proxy.port), timeout=2.0)
            try:
                slow_sock.sendall(b"GET http://127.0.0.1/api/slow ")
                # Poll briefly until slow_sock holds the single connection slot, then verify 2nd socket gets 503
                got_503 = False
                for _ in range(10):
                    with socket.create_connection(("127.0.0.1", bounded_proxy.port), timeout=2.0) as s2:
                        s2.sendall(
                            f"GET http://127.0.0.1:{self.http_port}/api/check HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{self.http_port}\r\n\r\n".encode("latin-1")
                        )
                        resp_2 = s2.recv(4096).decode("latin-1", errors="replace")
                        if resp_2.startswith("HTTP/1.1 503"):
                            got_503 = True
                            break
                self.assertTrue(got_503, "Expected 503 when concurrency capacity is saturated")
            finally:
                slow_sock.close()

            # After slow socket closes/times out, slot is released and normal HTTP succeeds
            with httpx.Client(proxy=bounded_proxy.proxy_url, follow_redirects=False, timeout=5.0) as client:
                r_ok = client.get(f"http://127.0.0.1:{self.http_port}/api/recovered")
                self.assertEqual(r_ok.status_code, 200)

    def test_multi_ip_validated_failover_without_second_dns_lookup(self) -> None:
        dialed: list[str] = []

        class _FailoverBackend(httpcore.NetworkBackend):
            def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
                dialed.append(host)
                if host == "1.1.1.1":
                    raise OSError("first CDN IP unreachable")
                return object()  # type: ignore[return-value]

            def connect_unix_socket(self, path, timeout=None, socket_options=None):
                raise AssertionError("unix socket forbidden")

            def sleep(self, seconds):
                return None

        dns_calls = {"n": 0}

        def dns_once(host: str, port: int | None) -> list[str]:
            dns_calls["n"] += 1
            return ["1.1.1.1", "8.8.8.8"] if dns_calls["n"] == 1 else ["127.0.0.1"]

        validated = resolve_public_host_ips("cdn.example", 443, resolve_fn=dns_once)
        backend = SSRFPinnedNetworkBackend(allow_private_targets=False, resolve_fn=dns_once, inner=_FailoverBackend())
        with backend.pin_host("cdn.example", validated):
            backend.connect_tcp("cdn.example", 443)
        self.assertEqual(dialed, ["1.1.1.1", "8.8.8.8"])
        self.assertEqual(dns_calls["n"], 1)

        # Mixed public + private pinned list fails closed before dialing ANY IP
        dialed.clear()
        with backend.pin_host("poison.example", ["1.1.1.1", "127.0.0.1"]), self.assertRaises(SSRFBlockedError):
            backend.connect_tcp("poison.example", 443)
        self.assertEqual(dialed, [])

    def test_strict_policy_rejects_unknown_fields_empty_prefixes_aliases_and_dirty_origins(self) -> None:
        # Finding A: empty path_prefixes, misspelled keys, and conflicting snake/camel aliases all fail closed
        for bad_policy in (
            {"allow": [{"origin": "https://api.github.com", "methods": ["GET"], "path_prefixes": []}]},
            {"allow": [{"origin": "https://api.github.com", "methods": ["GET"], "path_prefix": ["/repos/"]}]},
            {
                "allow": [
                    {
                        "origin": "https://api.github.com",
                        "path_prefixes": ["/repos/"],
                        "pathPrefixes": ["/orgs/"],
                    }
                ]
            },
            {"allo": []},
            {"guest_env": {"A": "1"}, "guestEnv": {"B": "2"}},
            {"strip_env": ["A"], "stripEnv": ["B"]},
            {
                "allow": [
                    {
                        "origin": "https://api.github.com",
                        "credential": {
                            "header": "Authorization",
                            "placeholder": "tok",
                            "secret_env": "S",
                            "extra_typo": True,
                        },
                    }
                ]
            },
            {
                "allow": [
                    {
                        "origin": "https://api.github.com",
                        "credential": {
                            "header": "Authorization",
                            "placeholder": "tok",
                            "secret_env": "S1",
                            "secretEnv": "S2",
                        },
                    }
                ]
            },
        ):
            with self.assertRaises(ValueError, msg=f"Expected fail-closed rejection for {bad_policy!r}"):
                ep.EgressPolicy(bad_policy)

        # Malformed IOC field types fail closed
        bad_ioc = self.tmp / "bad_ioc_types.json"
        bad_ioc.write_text(json.dumps({"blocked_hosts": "evil.example"}), encoding="utf-8")
        with self.assertRaises(ValueError):
            ep.EgressPolicy({}, ioc_path=str(bad_ioc))

        # Finding E: _parse_origin rejects userinfo, path, query, fragment, missing scheme, or bad port
        for bad_origin in (
            "https://user:pw@api.github.com/sensitive?x=1#frag",
            "https://user@api.github.com",
            "https://api.github.com/repos",
            "https://api.github.com/",
            "https://api.github.com?x=1",
            "https://api.github.com#frag",
            "api.github.com",
            "https://api.github.com:0",
            "https://api.github.com:99999",
            "https://api.github.com:",
        ):
            with self.assertRaises(ValueError, msg=f"Expected strict origin rejection for {bad_origin!r}"):
                ep.EgressRule({"origin": bad_origin, "methods": ["GET"]})

    def test_monotonic_deadline_defeats_slow_drip_slowloris_and_plain_http_incremental_header_cap(self) -> None:
        # Finding B: 1-byte/40ms slow-drip client MUST be cut off at absolute client_timeout (~0.20s), not 3+s
        with ep.AgentEgressProxy(
            policy=self.policy,
            host_env={"GITHUB_TOKEN": self.real_secret},
            upstream_ca_file=str(self.cert_path),
            client_timeout=0.20,
        ) as fast_deadline_proxy:
            drip_payload = (
                f"GET http://127.0.0.1:{self.http_port}/api/slow HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.http_port}\r\n"
                "X-Pad: " + ("a" * 60) + "\r\n\r\n"
            ).encode("latin-1")
            t0 = time.monotonic()
            resp_bytes = b""
            with socket.create_connection(("127.0.0.1", fast_deadline_proxy.port), timeout=2.0) as sock:
                sock.settimeout(0.5)
                try:
                    for idx in range(len(drip_payload)):
                        sock.sendall(drip_payload[idx : idx + 1])
                        time.sleep(0.04)
                except OSError:
                    pass
                try:
                    resp_bytes = sock.recv(4096)
                except OSError:
                    pass
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.2, f"Slow-drip Slowloris was not bounded by monotonic deadline ({elapsed:.2f}s)")
            if resp_bytes:
                self.assertTrue(
                    resp_bytes.decode("latin-1", errors="replace").startswith("HTTP/1.1 408"),
                    f"Expected 408 timeout response, got {resp_bytes!r}",
                )
            self.assertEqual(self.upstream_hits, 0)

        # Finding C: Plain HTTP rejects >64 KiB header stream INCREMENTALLY even before \r\n\r\n is ever sent
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5.0) as sock:
            sock.settimeout(2.0)
            prefix = (
                f"GET http://127.0.0.1:{self.http_port}/api/big HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.http_port}\r\nX-Flood: "
            ).encode("latin-1")
            # Intentionally NO trailing \r\n\r\n; incremental parser must still reject with 431 right after 64 KiB
            try:
                sock.sendall(prefix + (b"B" * (MAX_HEADER_BYTES + 2048)))
            except OSError:
                pass
            resp_raw = sock.recv(4096).decode("latin-1", errors="replace")
            self.assertTrue(resp_raw.startswith("HTTP/1.1 431"), f"Expected incremental 431, got {resp_raw!r}")
        self.assertEqual(self.upstream_hits, 0)

    def test_pre_thread_bounded_worker_pool_localhost_resolution_and_finite_cli_validation(self) -> None:
        # Finding D: connection flood must return 503 WITHOUT spawning unbounded OS threads
        with ep.AgentEgressProxy(
            policy=self.policy,
            host_env={"GITHUB_TOKEN": self.real_secret},
            upstream_ca_file=str(self.cert_path),
            client_timeout=0.6,
            max_connections=2,
        ) as flood_proxy:
            base_threads = threading.active_count()
            holders = []
            try:
                for _ in range(2):
                    s = socket.create_connection(("127.0.0.1", flood_proxy.port), timeout=2.0)
                    s.sendall(b"GET http://127.0.0.1/api/hold ")
                    holders.append(s)
                time.sleep(0.05)

                got_503 = 0
                max_threads_seen = base_threads
                for _ in range(25):
                    with socket.create_connection(("127.0.0.1", flood_proxy.port), timeout=2.0) as excess:
                        excess.settimeout(1.0)
                        try:
                            excess.sendall(b"GET http://127.0.0.1/api/excess HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                        except OSError:
                            pass
                        reply = excess.recv(4096).decode("latin-1", errors="replace")
                        if reply.startswith("HTTP/1.1 503"):
                            got_503 += 1
                    max_threads_seen = max(max_threads_seen, threading.active_count())

                self.assertGreaterEqual(got_503, 20, f"Expected flood rejections with 503, got {got_503}/25")
                self.assertLessEqual(
                    max_threads_seen - base_threads,
                    4,
                    f"Worker threads grew unboundedly under flood: delta={max_threads_seen - base_threads}",
                )
            finally:
                for s in holders:
                    s.close()

        # Finding F: localhost bind guard resolves and verifies every address is loopback
        self.assertTrue(_is_loopback_bind_host("localhost", resolve_fn=lambda h, p: ["127.0.0.1", "::1"]))
        self.assertFalse(_is_loopback_bind_host("localhost", resolve_fn=lambda h, p: ["127.0.0.1", "192.0.2.5"]))
        self.assertFalse(
            _is_loopback_bind_host("localhost", resolve_fn=lambda h, p: (_ for _ in ()).throw(OSError("no dns")))
        )
        with self.assertRaises(ValueError):
            ep.AgentEgressProxy(
                policy=self.policy,
                host="localhost",
                resolve_fn=lambda h, p: ["192.0.2.5"],
            )

        # Finding G: NaN, Inf, -Inf, bool rejected in both proxy API and CLI parser
        for bad_timeout in (float("nan"), float("inf"), float("-inf"), -1.0, 0.0, True):
            with self.assertRaises(ValueError):
                ep.AgentEgressProxy(policy=self.policy, client_timeout=bad_timeout)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                ep.AgentEgressProxy(policy=self.policy, timeout=bad_timeout)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ep.AgentEgressProxy(policy=self.policy, max_connections=True)  # type: ignore[arg-type]

        parser = build_parser()
        for bad_argv in (
            ["--policy", "p.json", "--client-timeout", "nan"],
            ["--policy", "p.json", "--client-timeout", "inf"],
            ["--policy", "p.json", "--client-timeout", "-1"],
            ["--policy", "p.json", "--port", "70000"],
            ["--policy", "p.json", "--max-connections", "0"],
            ["--policy", "p.json", "--max-response-bytes", str(10**100)],
        ):
            with self.assertRaises(SystemExit):
                parser.parse_args(bad_argv)

    def test_v024_response_cap_numeric_localhost_bind_slow_reader_flood_and_tls_shutdown(self) -> None:
        # 1. max_response_bytes upper cap rejects huge values like 10**100 and MAX_RESPONSE_BYTES_CAP + 1
        for huge in (MAX_RESPONSE_BYTES_CAP + 1, 10**100):
            with self.assertRaises(ValueError):
                ep.AgentEgressProxy(policy=self.policy, max_response_bytes=huge)

        # 2. host='localhost' resolves ONCE, binds directly to validated numeric loopback IP & verifies getsockname()
        dns_calls = {"n": 0}

        def localhost_once(host: str, port: int | None) -> list[str]:
            dns_calls["n"] += 1
            return ["127.0.0.1"] if dns_calls["n"] == 1 else ["192.0.2.99"]

        with ep.AgentEgressProxy(
            policy=self.policy,
            host="localhost",
            resolve_fn=localhost_once,
        ) as local_proxy:
            self.assertEqual(dns_calls["n"], 1)
            self.assertEqual(local_proxy.host, "127.0.0.1")
            self.assertEqual(local_proxy._server.server_address[0], "127.0.0.1")
            self.assertTrue(ipaddress.ip_address(local_proxy._server.server_address[0]).is_loopback)

        # 3. Simultaneous flood with slow-reading rejected clients keeps accept loop responsive & threads bounded
        with ep.AgentEgressProxy(
            policy=self.policy,
            host_env={"GITHUB_TOKEN": self.real_secret},
            upstream_ca_file=str(self.cert_path),
            client_timeout=0.5,
            max_connections=2,
        ) as flood_proxy:
            base_threads = threading.active_count()
            holders = []
            flood_socks = []
            try:
                for _ in range(2):
                    s = socket.create_connection(("127.0.0.1", flood_proxy.port), timeout=2.0)
                    s.sendall(b"GET http://127.0.0.1/api/hold ")
                    holders.append(s)
                time.sleep(0.05)

                # Launch 20 simultaneous excess clients that NEVER call recv() (slow-reading rejected peers)
                flood_lock = threading.Lock()
                flood_done = threading.Barrier(20)

                def _connect_no_read() -> None:
                    flood_done.wait(timeout=3.0)
                    try:
                        s_ex = socket.create_connection(("127.0.0.1", flood_proxy.port), timeout=2.0)
                        with flood_lock:
                            flood_socks.append(s_ex)
                    except OSError:
                        pass

                attackers = [threading.Thread(target=_connect_no_read) for _ in range(20)]
                for t in attackers:
                    t.start()
                for t in attackers:
                    t.join(timeout=3.0)

                # Verify server worker threads stayed bounded (only attacker test threads exited)
                self.assertLessEqual(threading.active_count() - base_threads, 4)
            finally:
                for s in holders + flood_socks:
                    try:
                        s.close()
                    except OSError:
                        pass

            # Accept loop recovered and serves normal HTTP 200 once worker slots drain
            recovered = False
            with httpx.Client(proxy=flood_proxy.proxy_url, follow_redirects=False, timeout=5.0) as client:
                for _ in range(10):
                    r_ok = client.get(f"http://127.0.0.1:{self.http_port}/api/recovered")
                    if r_ok.status_code == 200:
                        recovered = True
                        break
                    time.sleep(0.05)
            self.assertTrue(recovered, "Expected proxy to recover and serve HTTP 200 after flood teardown")

        # 4. Clean stop() while worker is blocked mid-TLS-handshake exits quickly without hanging
        tls_proxy = ep.AgentEgressProxy(
            policy=self.policy,
            host_env={"GITHUB_TOKEN": self.real_secret},
            upstream_ca_file=str(self.cert_path),
            client_timeout=10.0,
        )
        tls_proxy.start()
        stalled_tls = socket.create_connection(("127.0.0.1", tls_proxy.port), timeout=2.0)
        try:
            stalled_tls.sendall(
                f"CONNECT 127.0.0.1:{self.up_port} HTTP/1.1\r\nHost: 127.0.0.1:{self.up_port}\r\n\r\n".encode("latin-1")
            )
            hdr = b""
            while b"\r\n\r\n" not in hdr:
                chunk = stalled_tls.recv(4096)
                if not chunk:
                    break
                hdr += chunk
            self.assertIn(b"200 Connection Established", hdr)
            # Intentionally never send TLS ClientHello; verify stop() aborts active socket cleanly in <1.5s
            t_stop = time.monotonic()
            tls_proxy.stop()
            self.assertLess(time.monotonic() - t_stop, 1.5)
        finally:
            stalled_tls.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
