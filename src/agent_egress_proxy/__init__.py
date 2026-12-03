"""Default-deny HTTP/HTTPS egress proxy with host-side credential injection."""

from agent_egress_proxy.proxy import (
    MAX_BODY_BYTES,
    MAX_LEAF_CACHE,
    SENSITIVE_HOST_ENV_KEYS,
    AgentEgressProxy,
    EgressPolicy,
    EgressRule,
    EphemeralCertAuthority,
    build_sandbox_env,
    redact_secrets,
    substitute_credential_headers,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AgentEgressProxy",
    "EgressPolicy",
    "EgressRule",
    "EphemeralCertAuthority",
    "MAX_BODY_BYTES",
    "MAX_LEAF_CACHE",
    "SENSITIVE_HOST_ENV_KEYS",
    "build_sandbox_env",
    "redact_secrets",
    "substitute_credential_headers",
]
