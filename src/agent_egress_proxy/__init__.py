"""Default-deny HTTP/HTTPS egress proxy with host-side credential injection."""

from agent_egress_proxy.proxy import (
    MAX_BODY_BYTES,
    MAX_HEADER_COUNT,
    MAX_LEAF_CACHE,
    MAX_RESPONSE_BYTES,
    RESERVED_SANDBOX_ENV_KEYS,
    SENSITIVE_HOST_ENV_KEYS,
    AgentEgressProxy,
    EgressPolicy,
    EgressRule,
    EphemeralCertAuthority,
    SSRFBlockedError,
    SSRFPinnedNetworkBackend,
    build_sandbox_env,
    redact_secrets,
    resolve_public_host_ips,
    substitute_credential_headers,
)

__version__ = "0.2.1"

__all__ = [
    "__version__",
    "AgentEgressProxy",
    "EgressPolicy",
    "EgressRule",
    "EphemeralCertAuthority",
    "MAX_BODY_BYTES",
    "MAX_HEADER_COUNT",
    "MAX_LEAF_CACHE",
    "MAX_RESPONSE_BYTES",
    "RESERVED_SANDBOX_ENV_KEYS",
    "SENSITIVE_HOST_ENV_KEYS",
    "SSRFBlockedError",
    "SSRFPinnedNetworkBackend",
    "build_sandbox_env",
    "redact_secrets",
    "resolve_public_host_ips",
    "substitute_credential_headers",
]
