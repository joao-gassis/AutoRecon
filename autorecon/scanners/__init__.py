"""Coletores (scanners) leves do AutoRecon.

Cada módulo é independente e retorna um objeto de ``autorecon.models``.
Nenhum deles realiza exploração, força bruta ou envio de payloads maliciosos.
"""

from .dns import resolve_target, check_tcp_reachability
from .http import probe_scheme, analyze_headers, collect_http
from .ports import scan_ports
from .publicfiles import check_public_files
from .javascript import scan_javascript
from .offensive import (
    analyze_exposure,
    check_tls,
    check_robots_disclosure,
    detect_tech,
    SENSITIVE_SERVICES,
)
from ..bruteforce import (
    LockoutTestResult,
    PasswordAuditResult,
    RateLimitPolicy,
    audit_password,
    generate_candidates,
    run_lockout_test,
)

__all__ = [
    "resolve_target",
    "check_tcp_reachability",
    "probe_scheme",
    "analyze_headers",
    "collect_http",
    "scan_ports",
    "check_public_files",
    "scan_javascript",
    "analyze_exposure",
    "check_tls",
    "check_robots_disclosure",
    "detect_tech",
    "SENSITIVE_SERVICES",
    "LockoutTestResult",
    "PasswordAuditResult",
    "RateLimitPolicy",
    "audit_password",
    "generate_candidates",
    "run_lockout_test",
]
