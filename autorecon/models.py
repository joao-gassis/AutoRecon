"""Modelos de dados do AutoRecon.

Todos os resultados são objetos ``dataclass`` simples (fáceis de testar e de
converter para JSON, se necessário). O relatório Markdown é gerado a partir
deles por ``autorecon.reporting.markdown_report``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now() -> datetime:
    """Retorna o instante atual em UTC (timezone-aware)."""
    return datetime.now(timezone.utc)


@dataclass
class DnsResult:
    """Resultado da etapa 1 (resolução DNS)."""

    host: str
    is_ip: bool
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    reverse_name: str | None = None
    resolution_error: str | None = None
    reachable: bool | None = None
    reachability_detail: str = ""
    reachability_error: str | None = None

    @property
    def all_ips(self) -> list[str]:
        """Lista única de IPv4 + IPv6 resolvidos."""
        return [*self.ipv4, *self.ipv6]

    @property
    def resolved(self) -> bool:
        return bool(self.ipv4 or self.ipv6)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "is_ip": self.is_ip,
            "ipv4": self.ipv4,
            "ipv6": self.ipv6,
            "reverse_name": self.reverse_name,
            "resolution_error": self.resolution_error,
            "reachable": self.reachable,
            "reachability_detail": self.reachability_detail,
            "reachability_error": self.reachability_error,
        }


@dataclass
class SchemeProbe:
    """Resultado de uma sondagem HTTP ou HTTPS em um esquema específico."""

    scheme: str
    url: str
    reachable: bool = False
    status_code: int | None = None
    reason: str = ""
    final_url: str = ""
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    body_snippet: str = ""
    title: str | None = None
    error: str | None = None
    elapsed_ms: int = 0

    @property
    def server_header(self) -> str | None:
        """Valor do cabeçalho Server, se presente."""
        return self.headers.get("server")

    @property
    def powered_by(self) -> str | None:
        return self.headers.get("x-powered-by")

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "url": self.url,
            "reachable": self.reachable,
            "status_code": self.status_code,
            "reason": self.reason,
            "final_url": self.final_url,
            "redirect_chain": self.redirect_chain,
            "headers": self.headers,
            "body_snippet": self.body_snippet,
            "title": self.title,
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class HeaderFinding:
    """Achado individual sobre um cabeçalho de segurança."""

    header: str
    present: bool
    value: str | None = None
    severity_if_missing: str = "Baixa"
    recommendation: str = ""
    note: str = ""

    @property
    def status(self) -> str:
        if not self.present:
            return "AUSENTE"
        if self.note:
            return "PRESENTE (atenção)"
        return "PRESENTE"


@dataclass
class HeaderAnalysis:
    """Análise completa dos cabeçalhos de uma resposta HTTP(S)."""

    scheme: str
    url: str
    status_code: int | None
    findings: list[HeaderFinding] = field(default_factory=list)
    info_disclosure: dict[str, str] = field(default_factory=dict)
    raw_headers: dict[str, str] = field(default_factory=dict)
    error: str | None = None

    @property
    def missing(self) -> list[HeaderFinding]:
        return [f for f in self.findings if not f.present]

    @property
    def present(self) -> list[HeaderFinding]:
        return [f for f in self.findings if f.present]

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "url": self.url,
            "status_code": self.status_code,
            "findings": [
                {
                    "header": f.header,
                    "present": f.present,
                    "value": f.value,
                    "severity_if_missing": f.severity_if_missing,
                    "recommendation": f.recommendation,
                    "note": f.note,
                    "status": f.status,
                }
                for f in self.findings
            ],
            "info_disclosure": self.info_disclosure,
            "raw_headers": self.raw_headers,
            "error": self.error,
        }


@dataclass
class PortResult:
    """Resultado de uma porta TCP na varredura connect."""

    port: int
    service: str
    open: bool
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "service": self.service,
            "open": self.open,
            "error": self.error,
        }


@dataclass
class PortScanResult:
    """Resultado agregado da varredura de portas."""

    host: str
    method: str = "TCP connect (sem privilégios de root)"
    scanned: int = 0
    open_ports: list[PortResult] = field(default_factory=list)
    closed_or_filtered: list[PortResult] = field(default_factory=list)
    elapsed_ms: int = 0
    interrupted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "method": self.method,
            "scanned": self.scanned,
            "open_ports": [p.to_dict() for p in self.open_ports],
            "closed_or_filtered_count": len(self.closed_or_filtered),
            "elapsed_ms": self.elapsed_ms,
            "interrupted": self.interrupted,
        }


@dataclass
class PublicFileResult:
    """Resultado da verificação de um arquivo público comum."""

    path: str
    url: str
    status_code: int | None = None
    accessible: bool = False
    content_type: str = ""
    content_length: int | None = None
    preview: str = ""
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "url": self.url,
            "status_code": self.status_code,
            "accessible": self.accessible,
            "content_type": self.content_type,
            "content_length": self.content_length,
            "preview": self.preview,
            "error": self.error,
        }


@dataclass
class PublicFileScanResult:
    """Resultado agregado da verificação de arquivos públicos."""

    scheme: str
    base_url: str
    checked: int = 0
    files: list[PublicFileResult] = field(default_factory=list)
    elapsed_ms: int = 0

    @property
    def exposed(self) -> list[PublicFileResult]:
        return [f for f in self.files if f.accessible]

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "base_url": self.base_url,
            "checked": self.checked,
            "files": [f.to_dict() for f in self.files],
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class ExposureResult:
    """Serviço sensível encontrado aberto (cruzamento com portas)."""

    port: int
    service: str
    severity: str
    vector: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "service": self.service,
            "severity": self.severity,
            "vector": self.vector,
        }


@dataclass
class TlsCertResult:
    """Inspeção do certificado TLS de uma porta HTTPS."""

    host: str
    port: int
    protocol: str | None = None
    cipher: str | None = None
    subject: str = ""
    issuer: str = ""
    subject_alt_names: list[str] = field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    days_to_expiry: int | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "cipher": self.cipher,
            "subject": self.subject,
            "issuer": self.issuer,
            "subject_alt_names": self.subject_alt_names,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "days_to_expiry": self.days_to_expiry,
            "error": self.error,
        }


@dataclass
class RobotsDisclosureResult:
    """Conteúdo de ``/robots.txt`` e caminhos proibidos listados."""

    base_url: str
    url: str
    status_code: int | None = None
    present: bool = False
    disallowed_paths: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_url": self.base_url,
            "url": self.url,
            "status_code": self.status_code,
            "present": self.present,
            "disallowed_paths": self.disallowed_paths,
            "error": self.error,
        }


@dataclass
class TechFingerprint:
    """Fingerprint passivo de tecnologias a partir de cabeçalhos."""

    server: str | None = None
    powered_by: str | None = None
    via: str | None = None
    generator: str | None = None
    technologies: list[str] = field(default_factory=list)
    detected_from: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "server": self.server,
            "powered_by": self.powered_by,
            "via": self.via,
            "generator": self.generator,
            "technologies": self.technologies,
            "detected_from": self.detected_from,
        }


@dataclass
class EndpointObservation:
    """Endpoint descoberto passivamente em HTML/JavaScript."""

    url: str
    source: str
    parameter_names: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    priority: str = "Baixa"
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "source": self.source,
            "parameter_names": self.parameter_names,
            "categories": self.categories,
            "priority": self.priority,
            "evidence": self.evidence,
        }


@dataclass
class JavascriptScanResult:
    """Resultado da coleta limitada e passiva de JavaScript same-origin."""

    scripts_checked: int = 0
    inline_blocks: int = 0
    endpoints: list[EndpointObservation] = field(default_factory=list)
    secret_indicators: list[dict[str, str]] = field(default_factory=list)
    internal_domains: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scripts_checked": self.scripts_checked,
            "inline_blocks": self.inline_blocks,
            "endpoints": [item.to_dict() for item in self.endpoints],
            "secret_indicators": self.secret_indicators,
            "internal_domains": self.internal_domains,
            "errors": self.errors,
        }


@dataclass
class ReconReport:
    """Agrega todos os resultados de uma execução do AutoRecon."""

    target: str
    started_at: datetime
    finished_at: datetime | None = None
    dns: DnsResult | None = None
    http_probes: list[SchemeProbe] = field(default_factory=list)
    header_analyses: list[HeaderAnalysis] = field(default_factory=list)
    port_scan: PortScanResult | None = None
    public_files: list[PublicFileScanResult] = field(default_factory=list)
    exposures: list[ExposureResult] = field(default_factory=list)
    tls_cert: TlsCertResult | None = None
    robots_disclosure: RobotsDisclosureResult | None = None
    tech_fingerprint: TechFingerprint | None = None
    javascript: JavascriptScanResult | None = None
    new_findings: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    interrupted: bool = False
    tool_version: str = "1.0.0"
    tool_name: str = "AutoRecon"

    @property
    def duration_seconds(self) -> float:
        end = self.finished_at or utc_now()
        return max(0.0, (end - self.started_at).total_seconds())

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "dns": self.dns.to_dict() if self.dns else None,
            "http_probes": [p.to_dict() for p in self.http_probes],
            "header_analyses": [a.to_dict() for a in self.header_analyses],
            "port_scan": self.port_scan.to_dict() if self.port_scan else None,
            "public_files": [p.to_dict() for p in self.public_files],
            "exposures": [e.to_dict() for e in self.exposures],
            "tls_cert": self.tls_cert.to_dict() if self.tls_cert else None,
            "robots_disclosure": self.robots_disclosure.to_dict() if self.robots_disclosure else None,
            "tech_fingerprint": self.tech_fingerprint.to_dict() if self.tech_fingerprint else None,
            "javascript": self.javascript.to_dict() if self.javascript else None,
            "new_findings": self.new_findings,
            "errors": self.errors,
            "interrupted": self.interrupted,
            "duration_seconds": round(self.duration_seconds, 2),
        }
