"""Etapa 5 — Geração do relatório Markdown.

O relatório é pensado para leitura executiva (resumo com nota de postura e
achados priorizados) seguida de evidências técnicas e recomendações
rápidas de mitigação.
"""

from __future__ import annotations

import re
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from ..models import (
    DnsResult,
    HeaderAnalysis,
    PortScanResult,
    PublicFileScanResult,
    ReconReport,
    RobotsDisclosureResult,
    TechFingerprint,
    TlsCertResult,
)
from ..exceptions import ReportError


# ---------------------------------------------------------------------------
# Severidade / score
# ---------------------------------------------------------------------------

# Peso de cada severidade na nota de postura (0-100).
_SEVERITY_WEIGHT = {
    "Crítica": 25,
    "Alta": 15,
    "Média": 8,
    "Baixa": 3,
    "Info": 0,
}

_SEVERITY_ICON = {
    "Crítica": "🔴",
    "Alta": "🟠",
    "Média": "🟡",
    "Baixa": "🔵",
    "Info": "⚪",
}


def _score_posture(findings: list[dict[str, Any]]) -> tuple[int, str]:
    """Calcula uma nota de 0 a 100 e seu rótulo a partir dos achados."""
    penalty = sum(_SEVERITY_WEIGHT.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 90:
        label = "Excelente"
    elif score >= 75:
        label = "Boa"
    elif score >= 50:
        label = "Regular"
    elif score >= 25:
        label = "Ruim"
    else:
        label = "Crítica"
    return score, label


def _coverage_notes(report: ReconReport) -> list[str]:
    """Indica lacunas de cobertura que podem mascarar uma postura melhor."""
    notes: list[str] = []
    if report.header_analyses:
        failed = [a for a in report.header_analyses if a.error]
        if failed:
            schemes = ", ".join(a.scheme.upper() for a in failed)
            notes.append(f"análise de cabeçalhos HTTP indisponível ({schemes})")
    elif not report.http_probes:
        notes.append("sondagem HTTP/HTTPS não executada ou sem resposta")
    for scan in report.public_files:
        errors = [p for p in scan.files if p.error]
        if errors:
            notes.append(
                f"{len(errors)} de {len(scan.files)} arquivo(s) público(s) em "
                f"{scan.scheme.upper()} não {'puderam' if len(errors) > 1 else 'pôde'} ser "
                f"{'verificados' if len(errors) > 1 else 'verificado'}"
            )
    if report.interrupted:
        notes.append("execução interrompida antes do fim")
    return notes


def _severity_rank(severity: str) -> int:
    order = {"Crítica": 0, "Alta": 1, "Média": 2, "Baixa": 3, "Info": 4}
    return order.get(severity, 5)


# ---------------------------------------------------------------------------
# Achados agregados (usados no resumo e na seção de achados)
# ---------------------------------------------------------------------------

def _header_findings(analysis: HeaderAnalysis) -> list[dict[str, Any]]:
    """Transforma cabeçalhos ausentes/atencao em achados padronizados."""
    out: list[dict[str, Any]] = []
    if analysis.error and not analysis.findings:
        return out
    for finding in analysis.missing:
        out.append(
            {
                "category": "Cabeçalho de segurança",
                "title": f"{finding.header} ausente ({analysis.scheme.upper()})",
                "severity": finding.severity_if_missing,
                "evidence": (
                    f"Cabeçalho `{finding.header}` não encontrado na resposta "
                    f"HTTP {analysis.status_code or '—'} de `{analysis.url}`."
                ),
                "target": analysis.url,
                "recommendation": finding.recommendation,
            }
        )
    # Presentes com ressalvas (ex.: CSP com unsafe-inline, HSTS via HTTP).
    for finding in analysis.present:
        if finding.note:
            out.append(
                {
                    "category": "Cabeçalho de segurança",
                    "title": f"{finding.header}: {finding.note} ({analysis.scheme.upper()})",
                    "severity": "Média" if finding.header != "Content-Security-Policy" else "Média",
                    "evidence": f"Valor observado: `{finding.value}`",
                    "target": analysis.url,
                    "recommendation": finding.recommendation,
                }
            )
    return out


def _disclosure_findings(analysis: HeaderAnalysis) -> list[dict[str, Any]]:
    """Achados de vazamento de informação (Server/X-Powered-By)."""
    out: list[dict[str, Any]] = []
    cors_origin = analysis.raw_headers.get("access-control-allow-origin", "")
    cors_credentials = analysis.raw_headers.get("access-control-allow-credentials", "")
    if cors_origin == "*" and cors_credentials.lower() == "true":
        out.append(
            {
                "category": "CORS",
                "title": "CORS combina origem curinga com credenciais",
                "severity": "Alta",
                "evidence": "Access-Control-Allow-Origin: * e Access-Control-Allow-Credentials: true.",
                "target": analysis.url,
                "recommendation": "Permita somente origens confiáveis e revise o envio de credenciais.",
            }
        )
    elif cors_origin == "*":
        out.append(
            {
                "category": "CORS",
                "title": "CORS permite qualquer origem",
                "severity": "Baixa",
                "evidence": "Access-Control-Allow-Origin: *.",
                "target": analysis.url,
                "recommendation": "Restrinja as origens se a resposta expuser dados ou endpoints sensíveis.",
            }
        )
    for header, value in analysis.info_disclosure.items():
        if header in ("server", "x-powered-by"):
            out.append(
                {
                    "category": "Exposição de informação",
                    "title": f"Cabeçalho `{header}` revela tecnologia ({analysis.scheme.upper()})",
                    "severity": "Baixa",
                    "evidence": f"`{header}: {value}`",
                    "target": analysis.url,
                    "recommendation": "Remova ou genericize o cabeçalho em produção.",
                }
            )
    set_cookie = analysis.raw_headers.get("set-cookie", "")
    if set_cookie:
        cookie_lower = set_cookie.lower()
        if "secure" not in cookie_lower and analysis.scheme == "https":
            out.append(
                {
                    "category": "Autenticação e sessão",
                    "title": "Cookie de sessão sem flag Secure",
                    "severity": "Média",
                    "evidence": "Set-Cookie observado sem o atributo Secure.",
                    "target": analysis.url,
                    "recommendation": "Aplique Secure aos cookies de sessão para impedir envio por HTTP.",
                }
            )
        if "httponly" not in cookie_lower:
            out.append(
                {
                    "category": "Autenticação e sessão",
                    "title": "Cookie sem flag HttpOnly",
                    "severity": "Média",
                    "evidence": "Set-Cookie observado sem o atributo HttpOnly.",
                    "target": analysis.url,
                    "recommendation": "Aplique HttpOnly aos cookies de sessão quando não precisarem de JavaScript.",
                }
            )
        if "samesite" not in cookie_lower:
            out.append(
                {
                    "category": "Autenticação e sessão",
                    "title": "Cookie sem atributo SameSite",
                    "severity": "Baixa",
                    "evidence": "Set-Cookie observado sem SameSite.",
                    "target": analysis.url,
                    "recommendation": "Defina SameSite=Lax ou Strict conforme o fluxo de autenticação.",
                }
            )
    return out


def _port_findings(scan: PortScanResult) -> list[dict[str, Any]]:
    """Achados de portas abertas, priorizando portas sensíveis."""
    from ..config import HIGH_RISK_PORTS

    out: list[dict[str, Any]] = []
    for port in scan.open_ports:
        if port.port in HIGH_RISK_PORTS:
            out.append(
                {
                    "category": "Porta exposta",
                    "title": f"Porta {port.port}/{port.service} aberta (risco elevado)",
                    "severity": "Alta",
                    "evidence": f"TCP connect bem-sucedido em {scan.host}:{port.port}.",
                    "target": f"{scan.host}:{port.port}",
                    "recommendation": (
                        "Restrinja o acesso por firewall/VPN e desative o serviço "
                        "se não for necessário. Nunca exponha este serviço à internet."
                    ),
                }
            )
        else:
            out.append(
                {
                    "category": "Porta exposta",
                    "title": f"Porta {port.port}/{port.service} aberta",
                    "severity": "Info",
                    "evidence": f"TCP connect bem-sucedido em {scan.host}:{port.port}.",
                    "target": f"{scan.host}:{port.port}",
                    "recommendation": (
                        "Confirme se o serviço é intencional. Aplique firewall "
                        "por padrão e permita apenas origens confiáveis."
                    ),
                }
            )
    return out


def _file_findings(scans: list[PublicFileScanResult]) -> list[dict[str, Any]]:
    """Achados de arquivos públicos acessíveis."""
    out: list[dict[str, Any]] = []
    for scan in scans:
        for file_result in scan.exposed:
            path = file_result.path.lower()
            severity = "Baixa"
            if path.endswith("security.txt") or path.endswith("security.md"):
                severity = "Info"
            elif any(marker in path for marker in (
                "/.env", "/.git/", ".htpasswd", "backup", ".sql", ".log",
                "phpinfo", "debug",
            )):
                severity = "Alta"
            elif any(marker in path for marker in (
                "swagger", "openapi", "/docs", "graphiql", "/metrics", "/actuator/",
            )):
                severity = "Média"
            out.append(
                {
                    "category": "Arquivo público",
                    "title": f"Arquivo público acessível: `{file_result.path}`",
                    "severity": severity,
                    "evidence": (
                        f"HTTP {file_result.status_code} — "
                        f"{file_result.content_type or 'sem Content-Type'} — "
                        f"{file_result.content_length} bytes"
                    ),
                    "target": file_result.url,
                    "recommendation": (
                        "Remova ou restrinja o recurso quando não for necessário. "
                        "Se precisar permanecer público, revise o conteúdo e "
                        "garanta que não exponha segredos, logs, configurações, "
                        "caminhos internos ou endpoints administrativos."
                    ),
                }
            )
    return out


def _dns_findings(dns: Optional[DnsResult]) -> list[dict[str, Any]]:
    """Achados informativos de DNS (principalmente falhas)."""
    out: list[dict[str, Any]] = []
    if dns is None:
        return out
    if dns.resolution_error:
        out.append(
            {
                "category": "DNS",
                "title": "Resolução DNS falhou",
                "severity": "Alta",
                "evidence": dns.resolution_error,
                "target": dns.host,
                "recommendation": "Verifique se o domínio existe e o DNS está configurado.",
            }
        )
    elif not dns.reachable:
        out.append(
            {
                "category": "Disponibilidade",
                "title": "Host não respondeu a conexões TCP de verificação",
                "severity": "Info",
                "evidence": dns.reachability_detail or dns.reachability_error or "sem resposta",
                "target": dns.host,
                "recommendation": "Pode ser firewall/filtro; confirme se o serviço está ativo.",
            }
        )
    return out


def _offensive_findings(report: ReconReport) -> list[dict[str, Any]]:
    """Transforma exposições, TLS, robots e fingerprint em achados."""
    out: list[dict[str, Any]] = []
    for exp in report.exposures:
        out.append(
            {
                "category": "Exposição",
                "title": f"Serviço sensível exposto: {exp.service} ({exp.port}/tcp)",
                "severity": exp.severity,
                "evidence": f"Porta TCP {exp.port} aberta durante o connect scan.",
                "target": report.target,
                "recommendation": exp.vector,
            }
        )
    tls = report.tls_cert
    if tls is not None and not tls.error:
        if tls.days_to_expiry is not None and tls.days_to_expiry < 0:
            out.append(
                {
                    "category": "TLS",
                    "title": "Certificado TLS expirado",
                    "severity": "Alta",
                    "evidence": f"notAfter={tls.not_after}",
                    "target": tls.host,
                    "recommendation": "Renove o certificado e automatize a renovação.",
                }
            )
        elif tls.days_to_expiry is not None and tls.days_to_expiry <= 15:
            out.append(
                {
                    "category": "TLS",
                    "title": f"Certificado TLS expira em {tls.days_to_expiry} dia(s)",
                    "severity": "Média",
                    "evidence": f"notAfter={tls.not_after}",
                    "target": tls.host,
                    "recommendation": "Renove o certificado antes do vencimento.",
                }
            )
        if tls.protocol and tls.protocol in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"):
            out.append(
                {
                    "category": "TLS",
                    "title": f"Protocolo TLS obsoleto aceito: {tls.protocol}",
                    "severity": "Média",
                    "evidence": f"Handshake negociado em {tls.protocol}.",
                    "target": tls.host,
                    "recommendation": "Desative protocolos legados e aceite apenas TLS 1.2+.",
                }
            )
    robots = report.robots_disclosure
    if robots is not None and robots.present and robots.disallowed_paths:
        shown = ", ".join(robots.disallowed_paths[:10])
        out.append(
            {
                "category": "Information disclosure",
                "title": "robots.txt revela caminhos internos",
                "severity": "Baixa",
                "evidence": f"Disallow: {shown}",
                "target": robots.base_url,
                "recommendation": "Evite listar caminhos administrativos no robots.txt; use autenticação.",
            }
        )
    return out


def _javascript_findings(report: ReconReport) -> list[dict[str, Any]]:
    """Transforma descobertas JS passivas em itens para revisÃ£o manual."""
    result = report.javascript
    if result is None:
        return []
    out: list[dict[str, Any]] = []
    for endpoint in result.endpoints:
        if not endpoint.categories:
            continue
        out.append(
            {
                "category": "SuperfÃ­cie JavaScript",
                "title": f"Endpoint descoberto: {endpoint.url}",
                "severity": endpoint.priority,
                "evidence": f"Fonte: {endpoint.source}; parÃ¢metros: {', '.join(endpoint.parameter_names) or 'nenhum'}.",
                "target": endpoint.url,
                "recommendation": "Confirme autenticaÃ§Ã£o, autorizaÃ§Ã£o por objeto e validaÃ§Ã£o de entrada manualmente; nenhum payload foi enviado.",
            }
        )
    for indicator in result.secret_indicators:
        out.append(
            {
                "category": "PossÃ­vel segredo em JavaScript",
                "title": f"{indicator['kind']} em recurso pÃºblico",
                "severity": "Alta",
                "evidence": f"Fonte: {indicator['source']}; valor redigido: {indicator['value']}.",
                "target": indicator["source"],
                "recommendation": "Revogue e substitua o segredo se confirmado; prefira armazenamento no servidor e nÃ£o publique credenciais no frontend.",
            }
        )
    return out


def summarize_findings(report: ReconReport) -> list[dict[str, Any]]:
    """Agrega todos os achados de uma execução e ordena por severidade."""
    findings: list[dict[str, Any]] = []
    findings.extend(_dns_findings(report.dns))
    for analysis in report.header_analyses:
        findings.extend(_header_findings(analysis))
        findings.extend(_disclosure_findings(analysis))
    if report.port_scan:
        findings.extend(_port_findings(report.port_scan))
    findings.extend(_file_findings(report.public_files))
    findings.extend(_offensive_findings(report))
    findings.extend(_javascript_findings(report))

    findings.sort(key=lambda f: (_severity_rank(f["severity"]), f["category"], f["title"]))
    return findings


# ---------------------------------------------------------------------------
# Helpers de Markdown
# ---------------------------------------------------------------------------

def _md_escape(value: Any) -> str:
    """Escapa ``|`` e troca quebras de linha por ``<br>`` em células de tabela."""
    text = str(value if value is not None else "")
    text = text.replace("|", "\\|")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text.replace("\n", "<br>")


def _fmt_dt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _fmt_ms(ms: int) -> str:
    if ms < 1000:
        return f"{ms} ms"
    return f"{ms / 1000:.2f} s"


def _severity_badge(severity: str) -> str:
    icon = _SEVERITY_ICON.get(severity, "•")
    return f"{icon} {severity}"


# ---------------------------------------------------------------------------
# Seções do relatório
# ---------------------------------------------------------------------------

def _section_header(report: ReconReport) -> list[str]:
    lines = [
        "# Relatório de Reconhecimento — AutoRecon",
        "",
        f"**Alvo:** `{report.target}`  ",
        f"**Início:** {_fmt_dt(report.started_at)}  ",
        f"**Duração:** {report.duration_seconds:.2f} s  ",
        f"**Ferramenta:** {report.tool_name} v{report.tool_version}  ",
    ]
    if report.interrupted:
        lines.append("**Status:** ⚠️ execução interrompida pelo usuário (resultados parciais)  ")
    lines.extend(
        [
            "",
            "> ⚠️ **Aviso legal:** este relatório foi gerado para um teste de "
            "reconhecimento **autorizado** em laboratório ou ambiente com "
            "permissão por escrito. Não utilize estas informações para acessar "
            "sistemas sem autorização.",
            "",
        ]
    )
    return lines


def _section_executive(report: ReconReport, findings: list[dict[str, Any]]) -> list[str]:
    score, label = _score_posture(findings)
    counts: dict[str, int] = {"Crítica": 0, "Alta": 0, "Média": 0, "Baixa": 0, "Info": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    lines = ["## 1. Resumo executivo", ""]
    lines.append(
        f"A coleta de reconhecimento leve do alvo `{report.target}` foi concluída em "
        f"{report.duration_seconds:.2f} s e produziu **{len(findings)} achado(s)**. "
        f"Com base na ausência de cabeçalhos de segurança, portas expostas e "
        f"arquivos públicos acessíveis, a postura observada recebeu **{score}/100 ({label})**."
    )
    gaps = _coverage_notes(report)
    if gaps:
        lines.append("")
        lines.append(
            "⚠️ **Cobertura parcial:** "
            + "; ".join(gaps)
            + ". A nota pode estar superestimada; interprete-a junto às limitações."
        )
    lines.append("")
    lines.append("| Severidade | Quantidade |")
    lines.append("| --- | ---: |")
    for sev in ("Crítica", "Alta", "Média", "Baixa", "Info"):
        lines.append(f"| {_severity_badge(sev)} | {counts[sev]} |")
    lines.append("")

    # Resumo por etapa.
    lines.append("### Visão geral das etapas")
    lines.append("")
    lines.append("| Etapa | Resultado |")
    lines.append("| --- | --- |")

    # 1. DNS
    if report.dns:
        ips = ", ".join(report.dns.all_ips) or "—"
        reach = "sim" if report.dns.reachable else ("não" if report.dns.reachable is False else "n/d")
        lines.append(f"| 1. Resolução DNS | `{ips}` — acessível (TCP): **{reach}** |")
    else:
        lines.append("| 1. Resolução DNS | não executada |")

    # 2. HTTP
    reachable_http = [p for p in report.http_probes if p.reachable]
    if reachable_http:
        parts = []
        for probe in reachable_http:
            srv = probe.server_header or "Server não informado"
            parts.append(f"{probe.scheme.upper()} {probe.status_code} ({_md_escape(srv)})")
        lines.append("| 2. Cabeçalhos HTTP/HTTPS | " + "; ".join(parts) + " |")
    else:
        lines.append("| 2. Cabeçalhos HTTP/HTTPS | nenhuma resposta HTTP/HTTPS |")

    # 3. Portas
    if report.port_scan:
        opened = ", ".join(str(p.port) for p in report.port_scan.open_ports) or "nenhuma"
        lines.append(
            f"| 3. Varredura de portas | {report.port_scan.scanned} testadas — abertas: **{opened}** |"
        )
    else:
        lines.append("| 3. Varredura de portas | não executada |")

    # 4. Arquivos públicos
    if report.public_files:
        exposed = []
        for scan in report.public_files:
            for f in scan.exposed:
                exposed.append(f"{scan.scheme.upper()} `{f.path}`")
        lines.append(
            "| 4. Arquivos públicos | " + (", ".join(exposed) if exposed else "nenhum arquivo exposto encontrado") + " |"
        )
    else:
        lines.append("| 4. Arquivos públicos | não executado |")

    lines.append("")

    # Top achados.
    top = [f for f in findings if f["severity"] in ("Crítica", "Alta")][:5]
    lines.append("### Principais pontos de atenção")
    lines.append("")
    if top:
        for f in top:
            lines.append(f"- {_severity_badge(f['severity'])} — **{f['title']}**")
    elif findings:
        lines.append("- Nenhum achado de severidade Crítica/Alta; veja a tabela completa abaixo.")
    else:
        lines.append("- Nenhum achado relevante foi coletado.")
    if report.interrupted:
        lines.append("- ⚠️ A execução foi interrompida antes do fim; os dados podem estar incompletos.")
    if report.errors:
        lines.append(f"- ⚠️ {len(report.errors)} erro(s) não-fatal(is) durante a execução (detalhes na seção 3).")
    lines.append("")
    return lines


def _section_dns(dns: Optional[DnsResult]) -> list[str]:
    lines = ["## 2. Evidências técnicas", "", "### 2.1 Resolução DNS e acessibilidade", ""]
    if dns is None:
        lines.extend(["Etapa não executada.", ""])
        return lines
    lines.append("| Campo | Valor |")
    lines.append("| --- | --- |")
    lines.append(f"| Host analisado | `{_md_escape(dns.host)}` |")
    lines.append(f"| É endereço IP literal | {'sim' if dns.is_ip else 'não'} |")
    lines.append(f"| IPv4 | {', '.join(f'`{ip}`' for ip in dns.ipv4) or '—'} |")
    lines.append(f"| IPv6 | {', '.join(f'`{ip}`' for ip in dns.ipv6) or '—'} |")
    lines.append(f"| Reverse DNS (PTR) | `{dns.reverse_name}` |" if dns.reverse_name else "| Reverse DNS (PTR) | — |")
    if dns.resolution_error:
        lines.append(f"| Erro de resolução | {_md_escape(dns.resolution_error)} |")
    if dns.reachable is None:
        lines.append("| Acessibilidade (TCP) | não verificada |")
    else:
        status = "✅ acessível" if dns.reachable else "❌ sem resposta"
        lines.append(f"| Acessibilidade (TCP) | {status} — {_md_escape(dns.reachability_detail)} |")
    lines.append("")
    return lines


def _section_http(report: ReconReport) -> list[str]:
    lines = ["### 2.2 Sondagem HTTP/HTTPS", ""]
    if not report.http_probes:
        lines.extend(["Nenhuma sonda HTTP/HTTPS executada.", ""])
        return lines

    lines.append("| Esquema | URL testada | Status | Servidor | Redireciona para | Observação |")
    lines.append("| --- | --- | ---: | --- | --- | --- |")
    for probe in report.http_probes:
        status = f"{probe.status_code} {_md_escape(probe.reason)}" if probe.status_code is not None else "—"
        server = _md_escape(probe.server_header or "—")
        final = probe.final_url if probe.final_url and probe.final_url != probe.url else "—"
        if probe.reachable:
            note = f"título: {_md_escape(probe.title)}" if probe.title else "ok"
        else:
            note = _md_escape(probe.error or "sem resposta")
        lines.append(
            f"| {probe.scheme.upper()} | `{_md_escape(probe.url)}` | {status} | {server} | "
            f"`{_md_escape(final)}` | {note} |"
        )
    lines.append("")

    # Cadeias de redirecionamento.
    for probe in report.http_probes:
        if probe.redirect_chain:
            lines.append(f"**Redirecionamentos em {probe.scheme.upper()}:**")
            lines.append("")
            for hop in probe.redirect_chain:
                lines.append(
                    f"- `{_md_escape(hop.get('from', ''))}` → `{_md_escape(hop.get('to', ''))}` "
                    f"(HTTP {hop.get('status', '?')})"
                )
            lines.append("")

    if report.header_analyses:
        lines.append("### 2.3 Cabeçalhos de segurança")
        lines.append("")
        for analysis in report.header_analyses:
            lines.append(f"#### {analysis.scheme.upper()} — `{_md_escape(analysis.url)}`")
            lines.append("")
            if analysis.error and not analysis.findings:
                lines.append(f"Não foi possível analisar cabeçalhos: {_md_escape(analysis.error)}")
                lines.append("")
                continue

            lines.append("| Cabeçalho | Status | Valor observado | Risco se ausente |")
            lines.append("| --- | --- | --- | --- |")
            for finding in analysis.findings:
                status = finding.status
                if finding.present:
                    status = "✅ Presente" + (" ⚠️" if finding.note else "")
                else:
                    status = "❌ Ausente"
                value = f"`{_md_escape(finding.value)}`" if finding.value else "—"
                risk = finding.severity_if_missing if not finding.present else "—"
                lines.append(f"| `{finding.header}` | {status} | {value} | {risk} |")
            lines.append("")

            if analysis.info_disclosure:
                lines.append("**Cabeçalhos informativos (tecnologia identificada):**")
                lines.append("")
                for header, value in analysis.info_disclosure.items():
                    lines.append(f"- `{header}: {_md_escape(value)}`")
                lines.append("")

            present_count = len(analysis.present)
            total = len(analysis.findings)
            lines.append(
                f"_Resultado: {present_count}/{total} cabeçalhos de segurança presentes._"
            )
            lines.append("")
    return lines


def _section_ports(scan: Optional[PortScanResult]) -> list[str]:
    lines = ["### 2.4 Varredura de portas TCP (connect)", ""]
    if scan is None:
        lines.extend(["Etapa não executada.", ""])
        return lines

    lines.append(
        f"- **Host:** `{scan.host}`  \n"
        f"- **Método:** {scan.method}  \n"
        f"- **Portas testadas:** {scan.scanned}  \n"
        f"- **Tempo:** {_fmt_ms(scan.elapsed_ms)}"
    )
    lines.append("")
    if scan.open_ports:
        lines.append("| Porta | Serviço provável | Estado |")
        lines.append("| ---: | --- | --- |")
        for port in scan.open_ports:
            lines.append(f"| {port.port}/tcp | {port.service} | ✅ aberta |")
        lines.append("")
    else:
        lines.append("Nenhuma porta aberta encontrada na lista testada.")
        lines.append("")
    return lines


def _section_files(scans: list[PublicFileScanResult]) -> list[str]:
    lines = ["### 2.5 Arquivos públicos comuns", ""]
    if not scans:
        lines.extend(["Etapa não executada.", ""])
        return lines

    for scan in scans:
        lines.append(f"**Base:** `{_md_escape(scan.base_url)}` ({scan.checked} caminho(s) verificado(s), "
                     f"{_fmt_ms(scan.elapsed_ms)})")
        lines.append("")
        lines.append("| Caminho | Status HTTP | Acessível | Content-Type | Tamanho |")
        lines.append("| --- | ---: | --- | --- | ---: |")
        for file_result in scan.files:
            status = str(file_result.status_code) if file_result.status_code is not None else "—"
            if file_result.accessible:
                accessible = "✅ sim"
            elif file_result.error and "soft-404" in file_result.error:
                accessible = "⚠️ não (HTML genérico)"
            elif file_result.error:
                accessible = f"⚠️ erro: {_md_escape(file_result.error)}"
            else:
                accessible = "não"
            size = f"{file_result.content_length} B" if file_result.content_length is not None else "—"
            lines.append(
                f"| `{file_result.path}` | {status} | {accessible} | "
                f"{_md_escape(file_result.content_type or '—')} | {size} |"
            )
        lines.append("")

        for file_result in scan.files:
            if file_result.accessible and file_result.preview:
                lines.append(f"**Trecho de `{file_result.path}`:**")
                lines.append("")
                lines.append("```text")
                lines.append(file_result.preview)
                lines.append("```")
                lines.append("")
    return lines


def _section_offensive(report: ReconReport) -> list[str]:
    """Seções 2.6–2.9: recursos ofensivos leves."""
    lines: list[str] = []

    if report.exposures:
        lines.append("### 2.6 Serviços sensíveis expostos")
        lines.append("")
        lines.append("| Porta | Serviço | Severidade | Vetor de validação (autorizado) |")
        lines.append("| ---: | --- | --- | --- |")
        for exp in report.exposures:
            lines.append(
                f"| {exp.port}/tcp | {_md_escape(exp.service)} | "
                f"{_severity_badge(exp.severity)} | {_md_escape(exp.vector)} |"
            )
        lines.append("")

    tls = report.tls_cert
    if tls is not None:
        lines.append("### 2.7 Certificado TLS")
        lines.append("")
        if tls.error:
            lines.append(f"Não foi possível inspecionar o certificado: {_md_escape(tls.error)}")
        else:
            lines.append("| Campo | Valor |")
            lines.append("| --- | --- |")
            lines.append(f"| Host | `{_md_escape(tls.host)}:{tls.port}` |")
            lines.append(f"| Protocolo | {_md_escape(tls.protocol or '—')} |")
            lines.append(f"| Cifra | `{_md_escape(tls.cipher or '—')}` |")
            lines.append(f"| Subject | {_md_escape(tls.subject or '—')} |")
            lines.append(f"| Issuer | {_md_escape(tls.issuer or '—')} |")
            sans = ", ".join(tls.subject_alt_names) or "—"
            lines.append(f"| SANs | {_md_escape(sans)} |")
            lines.append(f"| Válido até | {_md_escape(tls.not_after or '—')} |")
            if tls.days_to_expiry is not None:
                lines.append(f"| Dias para expirar | {tls.days_to_expiry} |")
        lines.append("")

    robots = report.robots_disclosure
    if robots is not None:
        lines.append("### 2.8 Divulgação via robots.txt")
        lines.append("")
        if robots.error:
            lines.append(f"Falha ao ler robots.txt: {_md_escape(robots.error)}")
        elif not robots.present:
            lines.append("robots.txt não encontrado (ou não retornou HTTP 200).")
        elif robots.disallowed_paths:
            lines.append("Caminhos listados como proibidos para crawlers (revisar manualmente):")
            lines.append("")
            for path in robots.disallowed_paths:
                lines.append(f"- `{_md_escape(path)}`")
        else:
            lines.append("robots.txt presente, sem caminhos Disallow relevantes.")
        lines.append("")

    fp = report.tech_fingerprint
    if fp is not None:
        lines.append("### 2.9 Fingerprint passivo de tecnologias")
        lines.append("")
        lines.append("| Campo | Valor |")
        lines.append("| --- | --- |")
        lines.append(f"| Server | {_md_escape(fp.server or '—')} |")
        lines.append(f"| X-Powered-By | {_md_escape(fp.powered_by or '—')} |")
        lines.append(f"| Via | {_md_escape(fp.via or '—')} |")
        lines.append(f"| Generator | {_md_escape(fp.generator or '—')} |")
        lines.append(
            f"| Tecnologias | {_md_escape(', '.join(fp.technologies) or 'nenhuma identificada')} |"
        )
        lines.append("")
    return lines


def _section_findings(findings: list[dict[str, Any]]) -> list[str]:
    lines = ["## 3. Achados detalhados", ""]
    if not findings:
        lines.extend(["Nenhum achado relevante foi coletado.", ""])
    else:
        lines.append("| # | Severidade | Categoria | Achado | Evidência | Recomendação |")
        lines.append("| ---: | --- | --- | --- | --- | --- |")
        for idx, finding in enumerate(findings, start=1):
            lines.append(
                f"| {idx} | {_severity_badge(finding['severity'])} | "
                f"{_md_escape(finding['category'])} | {_md_escape(finding['title'])} | "
                f"{_md_escape(finding['evidence'])} | {_md_escape(finding['recommendation'])} |"
            )
        lines.append("")

    if findings:
        lines.append("### Recomendações rápidas de mitigação")
        lines.append("")
        seen: set[str] = set()
        counter = 1
        for finding in findings:
            rec = finding["recommendation"]
            if rec in seen:
                continue
            seen.add(rec)
            lines.append(f"{counter}. **{finding['category']} — {finding['title']}**: {rec}")
            counter += 1
        lines.append("")
    return lines


def _section_methodology_and_errors(report: ReconReport) -> list[str]:
    lines = ["## 4. Metodologia, limitações e erros", ""]
    lines.append(
        "- **Escopo:** coleta passiva/ativa leve — resolução DNS, sondagem HTTP(S), "
        "varredura TCP connect de uma lista curta de portas e verificação de "
        "arquivos públicos padrão. Recursos ofensivos leves (opcionais): análise de "
        "exposição de portas, handshake TLS e leitura de robots.txt."
    )
    lines.append(
        "- **Fora do escopo:** exploração de vulnerabilidades, força bruta, "
        "fuzzing de diretórios, envio de payloads maliciosos, engenharia social."
    )
    lines.append(
        "- **Limitações:** os resultados refletem apenas a lista de portas e "
        "cabeçalhos configurada; um resultado vazio não garante que o alvo é seguro. "
        "Bloqueios de WAF/CDN podem alterar ou mascarar respostas."
    )
    lines.append("")

    lines.append("### Erros ou avisos durante a execução")
    lines.append("")
    if report.errors:
        for item in report.errors:
            lines.append(f"- {_md_escape(item)}")
    else:
        lines.append("- Nenhum erro não-fatal registrado.")
    lines.append("")

    lines.append(
        "> Este relatório foi gerado automaticamente pelo AutoRecon. "
        "Valide cada achado antes de agir; não o utilize sem autorização."
    )
    lines.append("")
    return lines


# ---------------------------------------------------------------------------
# API pública
# ---------------------------------------------------------------------------

def _finding_key(finding: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(finding.get("category", "")),
        str(finding.get("title", "")),
        str(finding.get("target", "")),
    )


def new_findings_since(report: ReconReport, baseline_path: str | Path) -> list[dict[str, Any]]:
    """Compara achados atuais com um JSON anterior sem acessar a rede."""
    try:
        payload = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
        previous = {_finding_key(item) for item in payload.get("findings", [])}
    except (OSError, ValueError, AttributeError):
        return summarize_findings(report)
    return [item for item in summarize_findings(report) if _finding_key(item) not in previous]


def _section_diff(report: ReconReport) -> list[str]:
    if not report.new_findings:
        return []
    lines = ["## Novidades desde a execuÃ§Ã£o anterior", "", f"{len(report.new_findings)} achado(s) novo(s):", ""]
    for item in report.new_findings:
        lines.append(f"- **{item['severity']}** — {_md_escape(item['title'])} ({_md_escape(item['target'])})")
    lines.append("")
    return lines


def render_markdown(report: ReconReport) -> str:
    """Renderiza o relatório completo em uma string Markdown."""
    findings = summarize_findings(report)

    lines: list[str] = []
    lines.extend(_section_header(report))
    lines.extend(_section_executive(report, findings))
    lines.extend(_section_dns(report.dns))
    lines.extend(_section_http(report))
    lines.extend(_section_ports(report.port_scan))
    lines.extend(_section_files(report.public_files))
    lines.extend(_section_offensive(report))
    lines.extend(_section_findings(findings))
    lines.extend(_section_diff(report))
    lines.extend(_section_methodology_and_errors(report))

    return "\n".join(lines).rstrip() + "\n"


def default_report_filename(target: str, when: Optional[datetime] = None) -> str:
    """Nome de arquivo padronizado: ``autorecon_<alvo>_<AAAAmmdd-HHMMSS>.md``."""
    when = when or datetime.now(timezone.utc)
    safe_target = re.sub(r"[^A-Za-z0-9._-]+", "_", target).strip("_") or "target"
    stamp = when.strftime("%Y%m%d-%H%M%S")
    return f"autorecon_{safe_target}_{stamp}.md"


def write_report(
    report: ReconReport,
    output_dir: str | Path,
    filename: Optional[str] = None,
) -> Path:
    """Renderiza e grava o relatório Markdown em disco.

    Returns:
        Caminho absoluto do arquivo criado.

    Raises:
        ReportError: Se não for possível criar o diretório ou gravar o arquivo.
    """
    try:
        directory = Path(output_dir).expanduser().resolve()
        directory.mkdir(parents=True, exist_ok=True)
        if filename:
            # Impede path traversal em nomes fornecidos pelo usuário.
            name = Path(filename).name
            if not name.lower().endswith(".md"):
                name += ".md"
        else:
            name = default_report_filename(report.target, report.started_at)
        path = directory / name
        path.write_text(render_markdown(report), encoding="utf-8")
        return path
    except OSError as exc:
        raise ReportError(f"Falha ao gravar o relatÃ³rio em {output_dir!r}: {exc}") from exc


def write_json_report(
    report: ReconReport,
    output_dir: str | Path,
    filename: Optional[str] = None,
) -> Path:
    """Grava o resultado completo e os achados em JSON."""
    try:
        directory = Path(output_dir).expanduser().resolve()
        directory.mkdir(parents=True, exist_ok=True)
        name = Path(filename).name if filename else default_report_filename(report.target, report.started_at).replace(".md", ".json")
        if not name.lower().endswith(".json"):
            name += ".json"
        path = directory / name
        payload = report.to_dict()
        payload["findings"] = summarize_findings(report)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return path
    except (OSError, TypeError, ValueError) as exc:
        raise ReportError(f"Falha ao gravar JSON em {output_dir!r}: {exc}") from exc
    except OSError as exc:
        raise ReportError(f"Não foi possível gravar o relatório em {output_dir!r}: {exc}") from exc
