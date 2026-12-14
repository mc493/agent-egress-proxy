"""End-to-end HTTP/HTTPS MITM, security invariant, and property tests for agent-egress-proxy."""

from __future__ import annotations

import datetime
import gzip
import http.server
import ipaddress
import json
import os
import random
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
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
from agent_egress_proxy.proxy import (  # noqa: E402
    MAX_BODY_BYTES,
    SSRFBlockedError,
    SSRFPinnedNetworkBackend,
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

        self.cert_path = self.tmp / "up.crt"
        self.key_path = self.tmp / "up.key"
        _write_test_tls_pair(self.cert_path, self.key_path)

        self.https_up = _ThreadedTestServer(("127.0.0.1", 0), UpstreamHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        self.https_up.socket = ctx.wrap_socket(self.https_up.socket, server_side=True)
        self.up_port = self.https_up.server_address[1]
        threading.Thread(target=self.https_up.serve_forever, daemon=True).start()

        self.http_up = _ThreadedTestServer(("127.0.0.1", 0), UpstreamHandler)
        self.http_port = self.http_up.server_address[1]
        threading.Thread(target=self.http_up.serve_forever, daemon=True).start()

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
        self.https_up.server_close()
        self.http_up.shutdown()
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
