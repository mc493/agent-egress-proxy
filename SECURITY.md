# Security Policy

## Supported Versions

The latest state is actively maintained on the `main` branch:

| Version / Branch | Supported |
| :--------------- | :-------- |
| `main`           | Yes       |
| Older tags       | No        |

## Reporting a Vulnerability

To report a security vulnerability, proxy bypass, SSRF evasion, credential-leakage vector, or header-smuggling flaw:

1. **Do NOT open a public GitHub issue.**
2. Submit a private report through **GitHub Private Vulnerability Reporting** (Security tab -> "Report a vulnerability").
3. Alternatively, email the maintainers directly at `nemospecialis@gmail.com`.

### Recommended Report Contents

- Clear description of the bypass or leakage mechanism and affected component.
- Minimal, reproducible Python test script using synthetic placeholder credentials and local mock servers.
- Suggested remediation or hardening patch if available.

### Response Policy

- Receipt of reports is acknowledged within **48 hours**.
- Confirmed vulnerabilities receive a regression test and patch prior to public disclosure.
- Reporters are credited in release notes unless anonymity is requested.
