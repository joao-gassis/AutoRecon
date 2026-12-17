"""Orquestrador das etapas de reconhecimento.

Este módulo é independente do terminal (não imprime nada): recebe um
:class:`~autorecon.models.ReconReport` e o preenche chamando cada coletor.
É útil para testes unitários e para uso programático.

Ordem das etapas:

1. Resolução DNS + acessibilidade;
2. Sondagem HTTP/HTTPS + análise de cabeçalhos;
3. Varredura leve de portas TCP (connect scan);
4. Verificação de arquivos públicos comuns.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from .config import (
    COMMON_PATHS,
    COMMON_PORTS,
    DEFAULT_DNS_TIMEOUT,
    DEFAULT_HTTP_TIMEOUT,
    DEFAULT_MAX_WORKERS,
    DEFAULT_PORT_TIMEOUT,
)
from .exceptions import TargetResolutionError
from .http_util import backend_name
from .models import ReconReport
from .scanners import (
    analyze_exposure,
    check_public_files,
    check_robots_disclosure,
    check_tcp_reachability,
    check_tls,
    collect_http,
    detect_tech,
    resolve_target,
    scan_ports,
    scan_javascript,
)
from .target import Target

# Callback opcional de progresso: recebe (etapa, mensagem).
ProgressCallback = Callable[[str, str], None]


@dataclass
class ScanOptions:
    """Opções configuráveis de uma execução."""

    ports: list[int] = field(default_factory=lambda: sorted(COMMON_PORTS))
    port_timeout: float = DEFAULT_PORT_TIMEOUT
    http_timeout: float = DEFAULT_HTTP_TIMEOUT
    dns_timeout: float = DEFAULT_DNS_TIMEOUT
    max_workers: int = DEFAULT_MAX_WORKERS
    scheme: Optional[str] = None  # "http" ou "https" ou None (ambos)
    http_port: Optional[int] = None  # porta explícita para HTTP/arquivos
    paths: list[str] = field(default_factory=lambda: list(COMMON_PATHS))
    user_agent: Optional[str] = None
    skip_ports: bool = False
    skip_files: bool = False
    skip_http: bool = False
    # Recursos ofensivos leves: habilitados por padrão, desligáveis.
    check_tls: bool = False
    check_robots: bool = False
    check_javascript: bool = False
    max_js_scripts: int = 12
    skip_exposure: bool = False


def run_recon(
    target: Target,
    report: ReconReport,
    options: Optional[ScanOptions] = None,
    progress: Optional[ProgressCallback] = None,
) -> ReconReport:
    """Executa todas as etapas e preenche ``report``.

    Args:
        target: Alvo já validado por ``parse_target``.
        report: Instância de ``ReconReport`` que será preenchida.
        options: Opções de varredura.
        progress: Callback opcional ``(etapa, mensagem)``.

    Returns:
        O próprio ``report`` (preenchido), para conveniência de encadeamento.
    """
    opts = options or ScanOptions()

    def notify(stage: str, message: str) -> None:
        if progress is not None:
            try:
                progress(stage, message)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Etapa 1 — DNS e acessibilidade
    # ------------------------------------------------------------------
    notify("dns", f"Resolvendo {target.host}...")
    try:
        dns = resolve_target(target, timeout=opts.dns_timeout)
    except TargetResolutionError as exc:
        report.dns = None
        report.errors.append(str(exc))
        notify("dns", str(exc))
        return report

    report.dns = dns

    # Acessibilidade: porta explícita, porta da URL ou 443/80.
    explicit_port = opts.http_port or target.port_hint
    probe_ports = [explicit_port] if explicit_port else [443, 80]
    reachable, detail, reach_err = check_tcp_reachability(
        dns.all_ips, ports=probe_ports, timeout=min(3.0, opts.http_timeout)
    )
    dns.reachable = reachable
    dns.reachability_detail = detail
    dns.reachability_error = reach_err
    notify("dns", detail)

    # ------------------------------------------------------------------
    # Etapa 2 — HTTP/HTTPS e cabeçalhos
    # ------------------------------------------------------------------
    if not opts.skip_http:
        notify("http", "Sondando HTTP/HTTPS e analisando cabeçalhos...")
        probes, analyses = collect_http(
            target,
            timeout=opts.http_timeout,
            scheme=opts.scheme,
            port=opts.http_port,
            user_agent=opts.user_agent,
        )
        report.http_probes = probes
        report.header_analyses = analyses

        if opts.check_javascript:
            notify("javascript", "Analisando JavaScript e rotas descobertas...")
            report.javascript = scan_javascript(
                target,
                probes,
                timeout=opts.http_timeout,
                max_scripts=opts.max_js_scripts,
                user_agent=opts.user_agent or "AutoRecon/1.0",
            )

        # Descobre qual esquema responder de fato (para as etapas seguintes).
        active_schemes = [p.scheme for p in probes if p.reachable]
    else:
        active_schemes = []

    # ------------------------------------------------------------------
    # Etapa 3 — Varredura de portas
    # ------------------------------------------------------------------
    if not opts.skip_ports and dns.all_ips:
        notify("ports", "Varredura leve de portas TCP (connect)...")
        scan_ip = dns.all_ips[0]  # IPv4 primeiro, se houver.
        port_scan = scan_ports(
            scan_ip,
            ports=opts.ports,
            timeout=opts.port_timeout,
            max_workers=opts.max_workers,
            progress=True,
        )
        report.port_scan = port_scan
        if port_scan.interrupted:
            # Mantém o relatório consistente com a interrupção solicitada.
            report.interrupted = True

    # ------------------------------------------------------------------
    # Etapa 4 — Arquivos públicos comuns
    # ------------------------------------------------------------------
    if not opts.skip_files and not opts.skip_http:
        notify("files", "Verificando arquivos públicos comuns...")
        schemes_for_files = active_schemes or (
            [opts.scheme] if opts.scheme else ["https", "http"]
        )
        for scheme in schemes_for_files:
            file_scan = check_public_files(
                target,
                scheme=scheme,
                timeout=opts.http_timeout,
                port=opts.http_port,
                paths=opts.paths,
            )
            report.public_files.append(file_scan)

    # ------------------------------------------------------------------
    # Etapa 5 — Recursos ofensivos leves (opcionais)
    # ------------------------------------------------------------------
    if opts.check_robots and not opts.skip_http:
        notify("robots", "Lendo /robots.txt e caminhos proibidos...")
        robots_scheme = (active_schemes or ([opts.scheme] if opts.scheme else ["https", "http"]))[0]
        report.robots_disclosure = check_robots_disclosure(
            target,
            scheme=robots_scheme,
            port=opts.http_port,
            timeout=opts.http_timeout,
            user_agent=opts.user_agent,
        )

    if opts.check_tls:
        notify("tls", "Inspecionando certificado TLS (handshake)...")
        tls_port = opts.http_port or target.port_hint or 443
        tls_host = dns.ipv4[0] if dns.ipv4 else target.host
        # Se a URL tem esquema explícito http, o usuário não pediu TLS.
        if opts.scheme != "http" and target.scheme != "http":
            report.tls_cert = check_tls(tls_host, port=tls_port, timeout=opts.http_timeout)

    if not opts.skip_exposure and report.port_scan is not None:
        report.exposures = analyze_exposure(
            [p.port for p in report.port_scan.open_ports]
        )

    if report.header_analyses:
        report.tech_fingerprint = detect_tech(report.header_analyses)

    return report


def selected_schemes_for_files(
    report: ReconReport, scheme: Optional[str]
) -> list[str]:
    """Determina os esquemas a usar na etapa de arquivos públicos."""
    reachable = [p.scheme for p in report.http_probes if p.reachable]
    if reachable:
        return reachable
    return [scheme] if scheme else ["https", "http"]


def describe_backend() -> str:
    """Texto informativo sobre o backend HTTP em uso."""
    return backend_name()
