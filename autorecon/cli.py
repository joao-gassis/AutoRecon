"""Interface de linha de comando (CLI) do AutoRecon.

Uso típico::

    python -m autorecon scan example.com
    python -m autorecon scan 127.0.0.1 --ports 80,443,8080

O fluxo é:

1. Se nenhum argumento for passado, exibe um guia de uso interativo.
2. Valida o alvo e mostra o **aviso de uso ético** + plano da execução.
3. Pede **confirmação explícita** (``sim``/``s``/``y``) antes de tocar o alvo.
   A flag ``--yes`` pula a pergunta — use apenas em automação autorizada.
4. Executa as 4 etapas de coleta, exibindo progresso no terminal.
5. Gera o relatório Markdown e mostra um resumo final.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from typing import Optional, Sequence

from . import __version__
from .config import (
    COMMON_PATHS,
    COMMON_PORTS,
    DEFAULT_DNS_TIMEOUT,
    DEFAULT_HTTP_TIMEOUT,
    DEFAULT_MAX_WORKERS,
    DEFAULT_PORT_TIMEOUT,
    DEFAULT_REPORT_DIR,
)
from .exceptions import AutoReconError, ReportError, ValidationError
from .bruteforce import (
    LocalMockAuthenticator,
    RateLimitPolicy,
    audit_password,
    evaluate_password_policy,
    generate_candidates,
    run_lockout_test,
)
from .models import ReconReport, utc_now
from .recon import ScanOptions, run_recon
from .reporting import write_report, write_json_report, new_findings_since, summarize_findings
from .scanners import (
    analyze_exposure,
    check_robots_disclosure,
    check_tls,
    collect_http,
    detect_tech,
)
from .target import Target, parse_target, split_lines
from .utils import (
    bullet,
    clear_status_line,
    colorize,
    configure_terminal,
    error,
    format_duration,
    info,
    kv,
    ok,
    print_banner,
    section,
    status_line,
    warn,
)
from .http_util import backend_name


# ---------------------------------------------------------------------------
# Aviso ético e confirmação
# ---------------------------------------------------------------------------

ETHICAL_NOTICE = f"""
╔══════════════════════════════════════════════════════════════╗
║                 ⚠  AVISO DE USO ÉTICO  ⚠                    ║
╠══════════════════════════════════════════════════════════════╣
║  O AutoRecon realiza coleta leve de informações de rede      ║
║  (DNS, HTTP, portas TCP comuns e arquivos públicos).         ║
║                                                              ║
║  • Use APENAS em sistemas que você possui ou para os quais   ║
║    tem autorização POR ESCRITO (pentest/laboratório).        ║
║  • Acessar ou testar sistemas de terceiros sem autorização   ║
║    é ilegal (no Brasil: Lei 12.737/2012 e Marco Civil).      ║
║  • Esta ferramenta NÃO explora vulnerabilidades nem realiza  ║
║    força bruta ou ataques.                                   ║
╚══════════════════════════════════════════════════════════════╝
"""


def display_ethical_notice() -> None:
    """Exibe o aviso de uso ético com destaque."""
    print(colorize(ETHICAL_NOTICE, "yellow", "bold"))


def request_confirmation(target_repr: str, assume_yes: bool = False) -> bool:
    """Pede confirmação explícita do usuário antes de iniciar a execução.

    Retorna ``True`` se o usuário confirmou (``sim``/``s``/``y``/``yes`` ou
    se ``--yes`` foi passado), ``False`` caso contrário.
    """
    if assume_yes:
        warn("--yes informado: confirmação explícita ignorada (use apenas em automação autorizada).")
        return True

    print()
    print(
        colorize("Você declara ter autorização explícita para testar ", "bold")
        + colorize(f"'{target_repr}'", "bold", "cyan")
        + colorize("?", "bold")
    )
    try:
        answer = input(colorize("Digite 'sim' para continuar (qualquer outra tecla cancela): ", "bold")).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer.lower() in {"sim", "s", "y", "yes"}


# ---------------------------------------------------------------------------
# Exibição de resultados no terminal
# ---------------------------------------------------------------------------

def show_dns_result(report: ReconReport) -> None:
    section("1. Resolução DNS e acessibilidade")
    dns = report.dns
    if dns is None:
        error("Resolução DNS não foi concluída.")
        return
    kv("Host", dns.host)
    kv("IPv4", ", ".join(dns.ipv4) if dns.ipv4 else "—")
    kv("IPv6", ", ".join(dns.ipv6) if dns.ipv6 else "—")
    kv("Reverse DNS", dns.reverse_name or "—")
    if dns.resolution_error:
        error(dns.resolution_error)
    elif dns.reachable:
        ok(dns.reachability_detail or "Host acessível")
    elif dns.reachable is False:
        warn(dns.reachability_detail or "Host não respondeu (pode estar protegido por firewall)")
    else:
        info("Acessibilidade não verificada")


def show_http_result(report: ReconReport) -> None:
    section("2. Cabeçalhos HTTP/HTTPS")
    if not report.http_probes:
        info("Etapa HTTP não executada.")
        return

    for probe in report.http_probes:
        label = probe.scheme.upper()
        if probe.reachable:
            server = probe.server_header or "não informado"
            ok(f"{label}: HTTP {probe.status_code} {probe.reason} — Server: {server}")
            if probe.final_url and probe.final_url != probe.url:
                info(f"  URL final: {probe.final_url}")
            if probe.redirect_chain:
                for hop in probe.redirect_chain:
                    info(f"  → {hop.get('from')} => {hop.get('to')} (HTTP {hop.get('status')})")
            if probe.title:
                info(f"  Título: {probe.title}")
            if probe.powered_by:
                info(f"  X-Powered-By: {probe.powered_by}")
        else:
            info(f"{label}: sem resposta ({probe.error or 'falha'} )")

    if report.header_analyses:
        print()
        for analysis in report.header_analyses:
            if analysis.error and not analysis.findings:
                continue
            print(colorize(f"  Análise de cabeçalhos ({analysis.scheme.upper()}):", "bold"))
            for finding in analysis.findings:
                if finding.present:
                    mark = "✓" if not finding.note else "!"
                    style = "green" if not finding.note else "yellow"
                    suffix = f" — {finding.note}" if finding.note else ""
                    print("    " + colorize(f"{mark} {finding.header}", style, "bold") + f": {finding.value}{suffix}")
                else:
                    print("    " + colorize(f"✗ {finding.header}", "red", "bold")
                          + colorize(f" (ausente — risco {finding.severity_if_missing})", "dim"))
            if analysis.info_disclosure:
                print(colorize("  Tecnologias expostas:", "bold"))
                for header, value in analysis.info_disclosure.items():
                    bullet(f"{header}: {value}", indent=4)
    print()


def show_ports_result(report: ReconReport) -> None:
    section("3. Varredura leve de portas TCP")
    scan = report.port_scan
    if scan is None:
        info("Etapa de portas não executada.")
        return
    info(f"{scan.scanned} portas testadas em {scan.host} ({scan.method}) — {format_duration(scan.elapsed_ms / 1000)}")
    tested_ports = sorted({item.port for item in scan.open_ports + scan.closed_or_filtered})
    if tested_ports:
        print(colorize("  Portas especificadas (TCP):", "bold"))
        for start in range(0, len(tested_ports), 10):
            print("    " + ", ".join(f"{port}/tcp" for port in tested_ports[start : start + 10]))
    if scan.open_ports:
        for port in scan.open_ports:
            ok(f"Porta {port.port}/tcp aberta — serviço provável: {port.service}")
    else:
        info("Nenhuma porta aberta na lista testada.")


def show_files_result(report: ReconReport) -> None:
    section("4. Arquivos públicos comuns")
    if not report.public_files:
        info("Etapa de arquivos públicos não executada.")
        return
    for scan in report.public_files:
        print(colorize(f"  {scan.base_url}  ({scan.checked} caminhos)", "bold"))
        for file_result in scan.files:
            if file_result.accessible:
                ok(f"{file_result.path} — HTTP {file_result.status_code} ({file_result.content_length} B)")
            elif file_result.status_code is not None:
                info(
                    f"{file_result.path} — HTTP {file_result.status_code}"
                    + (f" ({file_result.error})" if file_result.error else "")
                )
            else:
                warn(f"{file_result.path} — erro: {file_result.error}")
        print()


def show_files_result_human(report: ReconReport) -> None:
    """Mostra arquivos pÃºblicos de forma resumida e orientada a achados."""
    section("4. SuperfÃ­cie pÃºblica da aplicaÃ§Ã£o")
    if not report.public_files:
        info("A verificaÃ§Ã£o de arquivos pÃºblicos nÃ£o foi executada.")
        return

    total = sum(scan.checked for scan in report.public_files)
    exposed = [item for scan in report.public_files for item in scan.exposed]
    errors = [
        item
        for scan in report.public_files
        for item in scan.files
        if item.error and not item.accessible
    ]
    info(f"{total} caminhos consultados em {len(report.public_files)} protocolo(s).")
    if exposed:
        warn(f"{len(exposed)} recurso(s) responderam como pÃºblicos e merecem revisÃ£o:")
        for item in exposed:
            size = f"{item.content_length} B" if item.content_length is not None else "tamanho desconhecido"
            ok(f"{item.path} — HTTP {item.status_code} ({size})")
    else:
        ok("Nenhum arquivo pÃºblico relevante foi confirmado na lista consultada.")
    if errors:
        info(f"{len(errors)} caminho(s) tiveram erro de rede ou timeout; veja o relatÃ³rio para detalhes.")
    info("Os caminhos que retornaram 404/403 nÃ£o sÃ£o exibidos aqui para manter o terminal legÃ­vel.")
    print()


def show_javascript_result(report: ReconReport) -> None:
    """Exibe a descoberta passiva de JavaScript sem despejar o cÃ³digo."""
    result = report.javascript
    if result is None:
        return
    section("5. JavaScript e superfÃ­cie descoberta")
    info(f"{result.scripts_checked} script(s) analisado(s) e {result.inline_blocks} bloco(s) inline.")
    if result.endpoints:
        info(f"{len(result.endpoints)} endpoint(s) same-origin identificado(s):")
        for endpoint in sorted(result.endpoints, key=lambda item: (item.priority, item.url))[:30]:
            tags = ", ".join(endpoint.categories) or "sem classificaÃ§Ã£o"
            bullet(f"[{endpoint.priority}] {endpoint.url} — {tags}", indent=2)
    if result.secret_indicators:
        warn(f"{len(result.secret_indicators)} indicador(es) de segredo encontrado(s), sempre redigidos:")
        for item in result.secret_indicators[:20]:
            bullet(f"{item['kind']} em {item['source']} — {item['value']}", indent=2)
    if result.internal_domains:
        info("DomÃ­nios referenciados, nÃ£o acessados automaticamente: " + ", ".join(result.internal_domains[:20]))
    if result.errors:
        warn(f"{len(result.errors)} erro(s) na anÃ¡lise de JavaScript; consulte o relatÃ³rio.")
    print()


def show_offensive_result(report: ReconReport) -> None:
    """Exibe os resultados dos recursos ofensivos leves."""
    if report.exposures:
        section("5. Serviços sensíveis expostos")
        for exp in report.exposures:
            warn(f"{exp.port}/tcp — {exp.service} (severidade {exp.severity})")
            bullet(exp.vector, indent=4)
    if report.tls_cert is not None:
        tls = report.tls_cert
        section("6. Certificado TLS")
        if tls.error:
            warn(f"Falha ao inspecionar TLS: {tls.error}")
        else:
            ok(f"Protocolo: {tls.protocol} — cifra: {tls.cipher}")
            kv("Subject", tls.subject or "—")
            kv("Issuer", tls.issuer or "—")
            if tls.subject_alt_names:
                kv("SANs", ", ".join(tls.subject_alt_names))
            kv("Válido até", tls.not_after or "—")
            if tls.days_to_expiry is not None:
                kv("Dias para expirar", str(tls.days_to_expiry))
    if report.robots_disclosure is not None:
        robots = report.robots_disclosure
        section("7. Divulgação via robots.txt")
        if robots.error:
            warn(f"Falha ao ler robots.txt: {robots.error}")
        elif not robots.present:
            info("robots.txt não encontrado.")
        elif robots.disallowed_paths:
            warn(f"{len(robots.disallowed_paths)} caminho(s) Disallow listado(s):")
            for path in robots.disallowed_paths:
                bullet(path, indent=4)
        else:
            ok("robots.txt presente, sem caminhos Disallow relevantes.")
    if report.tech_fingerprint is not None:
        fp = report.tech_fingerprint
        if fp.technologies or fp.server or fp.powered_by:
            section("8. Fingerprint passivo")
            if fp.server:
                kv("Server", fp.server)
            if fp.powered_by:
                kv("X-Powered-By", fp.powered_by)
            if fp.generator:
                kv("Generator", fp.generator)
            if fp.technologies:
                kv("Tecnologias", ", ".join(fp.technologies))


def show_summary(report: ReconReport, report_path: Optional[str]) -> None:
    section("Resumo")
    findings = summarize_findings(report)
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    kv("Achados", f"{len(findings)} (Crítica: {counts.get('Crítica', 0)}, Alta: {counts.get('Alta', 0)}, "
                  f"Média: {counts.get('Média', 0)}, Baixa: {counts.get('Baixa', 0)}, Info: {counts.get('Info', 0)})")
    kv("Duração", format_duration(report.duration_seconds))
    if report.errors:
        kv("Erros não-fatais", str(len(report.errors)), style="yellow")
    if report.interrupted:
        warn("Execução interrompida pelo usuário — relatório parcial.")
    if report_path:
        ok(f"Relatório salvo em: {report_path}")
    else:
        warn("Relatório não foi salvo.")


# ---------------------------------------------------------------------------
# Construção do parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    """Monta o parser de argumentos do CLI.

    ``allow_abbrev=False`` desativa o *prefix matching* do argparse, que
    tornaria opções como ``--no-color`` ambíguas com ``--ports`` e
    ``--port-timeout``.
    """
    parser = argparse.ArgumentParser(
        prog="autorecon",
        allow_abbrev=False,
        description=(
            "AutoRecon — Automação de Reconhecimento Ético. "
            "Coleta leve de DNS, cabeçalhos HTTP, portas TCP comuns e "
            "arquivos públicos. Use somente com autorização."
        ),
        epilog="Exemplos:\n"
               "  python -m autorecon scan example.com\n"
               "  python -m autorecon scan 127.0.0.1 --ports 80,443,8080\n"
               "  python -m autorecon scan https://lab.local --output reports/",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser(
        "scan",
        allow_abbrev=False,
        help="Reconhecimento de um alvo",
        description="Executa as etapas de reconhecimento leve em um alvo autorizado.",
    )
    scan.add_argument("target", help="Domínio, IP ou URL do alvo (ex.: example.com, 127.0.0.1, https://lab.local)")

    scan.add_argument(
        "--ports",
        default=None,
        help=(
            "Lista de portas TCP a testar, separadas por vírgula/espaço. "
            f"Padrão: portas comuns ({len(COMMON_PORTS)} portas). "
            "Ex.: --ports 80,443,8080"
        ),
    )
    scan.add_argument(
        "--scheme",
        choices=("http", "https"),
        default=None,
        help="Testa apenas este esquema HTTP (padrão: tenta https e http).",
    )
    scan.add_argument(
        "--port",
        type=int,
        default=None,
        help=(
            "Porta explícita para as etapas HTTP e de arquivos públicos "
            "(ex.: --port 8080). Por padrão usa a porta da URL ou as portas padrão "
            "do esquema (80/443)."
        ),
    )
    scan.add_argument(
        "--port-timeout",
        type=float,
        default=DEFAULT_PORT_TIMEOUT,
        help=f"Timeout por porta TCP em segundos (padrão: {DEFAULT_PORT_TIMEOUT}).",
    )
    scan.add_argument(
        "--http-timeout",
        type=float,
        default=DEFAULT_HTTP_TIMEOUT,
        help=f"Timeout por requisição HTTP em segundos (padrão: {DEFAULT_HTTP_TIMEOUT}).",
    )
    scan.add_argument(
        "--dns-timeout",
        type=float,
        default=DEFAULT_DNS_TIMEOUT,
        help=f"Timeout da resolução DNS em segundos (padrão: {DEFAULT_DNS_TIMEOUT}).",
    )
    scan.add_argument(
        "--threads",
        type=int,
        default=DEFAULT_MAX_WORKERS,
        help=f"Número de threads para a varredura de portas (padrão: {DEFAULT_MAX_WORKERS}).",
    )
    scan.add_argument(
        "--user-agent",
        default=None,
        help="User-Agent customizado para as requisições HTTP.",
    )
    scan.add_argument(
        "--output",
        default=DEFAULT_REPORT_DIR,
        help=f"Diretório onde o relatório .md será salvo (padrão: ./{DEFAULT_REPORT_DIR}).",
    )
    scan.add_argument(
        "--output-file",
        default=None,
        help="Nome do arquivo do relatório (ex.: relatorio_lab.md). Padrão: gerado automaticamente.",
    )
    scan.add_argument(
        "--json-output",
        default=None,
        help="TambÃ©m salva o resultado completo em JSON (nome opcional).",
    )
    scan.add_argument(
        "--baseline",
        default=None,
        help="Compara os achados com um JSON anterior e marca novidades no relatÃ³rio.",
    )
    scan.add_argument(
        "--paths",
        default=None,
        help=(
            "Caminhos de arquivos públicos a verificar, separados por vírgula. "
            "Padrão: robots.txt, sitemap.xml, security.txt, .well-known/security.txt etc."
        ),
    )
    scan.add_argument("--skip-ports", action="store_true", help="Pula a varredura de portas.")
    scan.add_argument("--skip-files", action="store_true", help="Pula a verificação de arquivos públicos.")
    scan.add_argument("--skip-http", action="store_true", help="Pula a análise HTTP/HTTPS (e arquivos públicos).")
    scan.add_argument(
        "--check-tls",
        action="store_true",
        help="Inspeciona o certificado TLS (protocolo, emissor, expiração, SANs) via handshake.",
    )
    scan.add_argument(
        "--check-robots",
        action="store_true",
        help="Lê /robots.txt e lista caminhos Disallow para revisão manual.",
    )
    scan.add_argument(
        "--deep",
        action="store_true",
        help="Ativa verificações passivas adicionais de TLS, robots.txt e exposições.",
    )
    scan.add_argument(
        "--js-analysis",
        action="store_true",
        help="Analisa scripts same-origin, rotas, parâmetros e indicadores redigidos.",
    )
    scan.add_argument(
        "--max-js-scripts",
        type=int,
        default=12,
        help="Limita scripts same-origin analisados (padrão: 12).",
    )
    scan.add_argument(
        "--skip-exposure",
        action="store_true",
        help="Desativa o cruzamento de portas abertas com serviços sensíveis.",
    )
    scan.add_argument(
        "--yes", "-y",
        action="store_true",
        help="NÃO pedir confirmação (use apenas em automação com autorização garantida).",
    )
    scan.add_argument(
        "--no-color",
        action="store_true",
        help="Desativa cores ANSI na saída do terminal.",
    )

    # Novo comando: ``tls``
    tls = subparsers.add_parser(
        "tls",
        allow_abbrev=False,
        help="Inspeciona o certificado TLS de um host (handshake)",
        description="Inspeciona o certificado TLS de um host autorizado: protocolo, cifra, emissor, SANs e expiração.",
    )
    tls.add_argument("target", help="Host alvo (ex.: example.com, 127.0.0.1)")
    tls.add_argument("--port", type=int, default=443, help="Porta TLS (padrão: 443).")
    tls.add_argument("--timeout", type=float, default=DEFAULT_HTTP_TIMEOUT, help="Timeout em segundos.")
    tls.add_argument("--json", action="store_true", help="Saída em JSON (fácil de automatizar).")
    tls.add_argument("--yes", "-y", action="store_true", help="NÃO pedir confirmação.")
    tls.add_argument("--no-color", action="store_true", help="Desativa cores ANSI.")

    # Novo comando: ``exposure``
    exp = subparsers.add_parser(
        "exposure",
        allow_abbrev=False,
        help="Cruza portas abertas com serviços sensíveis",
        description="Varre portas e cruza com uma lista de serviços sensíveis; sugere vetores de validação (sem exploração).",
    )
    exp.add_argument("target", help="Host alvo (ex.: example.com, 127.0.0.1)")
    exp.add_argument("--ports", default=None, help=f"Portas TCP a testar (padrão: {len(COMMON_PORTS)} portas comuns).")
    exp.add_argument("--port-timeout", type=float, default=DEFAULT_PORT_TIMEOUT, help="Timeout por porta (s).")
    exp.add_argument("--threads", type=int, default=DEFAULT_MAX_WORKERS, help="Threads (padrão: 50).")
    exp.add_argument("--json", action="store_true", help="Saída em JSON.")
    exp.add_argument("--yes", "-y", action="store_true", help="NÃO pedir confirmação.")
    exp.add_argument("--no-color", action="store_true", help="Desativa cores ANSI.")

    # Novo comando: ``fingerprint``
    fp = subparsers.add_parser(
        "fingerprint",
        allow_abbrev=False,
        help="Fingerprint passivo de tecnologias via cabeçalhos HTTP",
        description="Coleta cabeçalhos HTTP/HTTPS e identifica tecnologias de forma passiva.",
    )
    fp.add_argument("target", help="Host ou URL alvo (ex.: example.com, http://127.0.0.1:8080)")
    fp.add_argument("--scheme", choices=("http", "https"), default=None, help="Testa apenas este esquema.")
    fp.add_argument("--port", type=int, default=None, help="Porta explícita.")
    fp.add_argument("--timeout", type=float, default=DEFAULT_HTTP_TIMEOUT, help="Timeout HTTP (s).")
    fp.add_argument("--user-agent", default=None, help="User-Agent customizado.")
    fp.add_argument("--json", action="store_true", help="Saída em JSON.")
    fp.add_argument("--yes", "-y", action="store_true", help="NÃO pedir confirmação.")
    fp.add_argument("--no-color", action="store_true", help="Desativa cores ANSI.")

    # Novo comando: ``robots``
    rb = subparsers.add_parser(
        "robots",
        allow_abbrev=False,
        help="Lê /robots.txt e lista caminhos proibidos",
        description="Lê /robots.txt do alvo autorizado e lista caminhos Disallow para revisão manual.",
    )
    rb.add_argument("target", help="Host ou URL alvo (ex.: example.com)")
    rb.add_argument("--scheme", choices=("http", "https"), default=None, help="Esquema (padrão: https).")
    rb.add_argument("--port", type=int, default=None, help="Porta explícita.")
    rb.add_argument("--timeout", type=float, default=DEFAULT_HTTP_TIMEOUT, help="Timeout HTTP (s).")
    rb.add_argument("--json", action="store_true", help="Saída em JSON.")
    rb.add_argument("--yes", "-y", action="store_true", help="NÃO pedir confirmação.")
    rb.add_argument("--no-color", action="store_true", help="Desativa cores ANSI.")

    # Ferramentas defensivas de autenticação: somente análise local/simulação.
    pa = subparsers.add_parser(
        "password-audit", allow_abbrev=False,
        help="Audita uma senha localmente sem exibir ou enviar o valor",
    )
    pa.add_argument("--password", default=None, help="Senha para auditoria (omita para usar prompt seguro).")
    pa.add_argument("--json", action="store_true", help="Saída em JSON.")
    pa.add_argument("--no-color", action="store_true", help="Desativa cores ANSI.")

    cg = subparsers.add_parser(
        "candidates", allow_abbrev=False,
        help="Gera candidatos limitados para laboratório offline",
    )
    cg.add_argument("--alphabet", required=True, help="Alfabeto pequeno do laboratório.")
    cg.add_argument("--min-length", type=int, required=True)
    cg.add_argument("--max-length", type=int, required=True)
    cg.add_argument("--limit", type=int, default=100, help="Máximo de candidatos (1–1000).")
    cg.add_argument("--json", action="store_true", help="Saída em JSON.")

    lt = subparsers.add_parser(
        "lockout-test", allow_abbrev=False,
        help="Simula lockout/rate limit em autenticador local",
    )
    lt.add_argument("--accepted-candidate", default=None, help="Candidato aceito pelo mock local (opcional).")
    lt.add_argument("--alphabet", default="ab", help="Alfabeto do mock.")
    lt.add_argument("--min-length", type=int, default=1)
    lt.add_argument("--max-length", type=int, default=2)
    lt.add_argument("--limit", type=int, default=20)
    lt.add_argument("--max-attempts", type=int, default=5)
    lt.add_argument("--initial-delay", type=float, default=0.0)
    lt.add_argument("--backoff-factor", type=float, default=2.0)
    lt.add_argument("--max-delay", type=float, default=5.0)
    lt.add_argument("--json", action="store_true", help="Saída em JSON.")

    auth = subparsers.add_parser(
        "auth-sim", allow_abbrev=False,
        help="Simula autenticaÃ§Ã£o, lockout e rate-limit somente offline",
    )
    auth.add_argument("--candidates", default="a,b,c,d", help="Candidatos fictÃ­cios separados por vÃ­rgula.")
    auth.add_argument("--accepted-candidate", default=None, help="Candidato aceito pelo mock local.")
    auth.add_argument("--max-attempts", type=int, default=5)
    auth.add_argument("--lockout-after", type=int, default=5)
    auth.add_argument("--rate-limit-after", type=int, default=None)
    auth.add_argument("--initial-delay", type=float, default=0.0)
    auth.add_argument("--backoff-factor", type=float, default=2.0)
    auth.add_argument("--max-delay", type=float, default=5.0)
    auth.add_argument("--json", action="store_true", help="SaÃ­da em JSON.")

    return parser


# ---------------------------------------------------------------------------
# Fluxo principal
# ---------------------------------------------------------------------------

def _parse_ports(value: Optional[str]) -> list[int]:
    """Interpreta a opção ``--ports`` em uma lista de inteiros válidos."""
    if value is None:
        return sorted(COMMON_PORTS)
    tokens = split_lines(value)
    if not tokens:
        return sorted(COMMON_PORTS)
    ports: set[int] = set()
    for token in tokens:
        if not token.isdigit():
            raise ValidationError(f"Porta inválida em --ports: {token!r}")
        port = int(token)
        if not 1 <= port <= 65535:
            raise ValidationError(f"Porta fora do intervalo 1-65535: {port}")
        ports.add(port)
    return sorted(ports)


def _parse_paths(value: Optional[str]) -> list[str]:
    """Interpreta ``--paths`` em uma lista de caminhos normalizados."""
    if value is None:
        return list(COMMON_PATHS)
    items = split_lines(value)
    result: list[str] = []
    for item in items:
        path = item if item.startswith("/") else f"/{item}"
        result.append(path)
    return result or list(COMMON_PATHS)


def _print_plan(target_repr: str, options: ScanOptions, output: str) -> None:
    """Mostra um plano resumido do que será executado."""
    section("Plano da execução")
    kv("Alvo", target_repr)
    kv("Etapas", "DNS+acessibilidade, HTTP/HTTPS+cabeçalhos, portas TCP, arquivos públicos")
    kv("Portas", ("pulada" if options.skip_ports else f"{len(options.ports)} portas TCP connect"))
    kv("Arquivos", ("pulada" if options.skip_files else f"{len(options.paths)} caminhos"))
    kv("Schemes", options.scheme or "https e http")
    kv("Porta HTTP", str(options.http_port) if options.http_port else "padrão do esquema (80/443)")
    kv("Backend HTTP", backend_name())
    kv("Relatório", output)
    print()


def run_scan(args: argparse.Namespace) -> int:
    """Executa o subcomando ``scan`` e retorna o código de saída."""
    configure_terminal(use_color=False if getattr(args, "no_color", False) else None)

    # 1) Validação do alvo.
    try:
        target = parse_target(args.target)
    except ValidationError as exc:
        print_banner(__version__)
        error(str(exc))
        return 2

    # 2) Opções + validação de ports/paths.
    try:
        ports = _parse_ports(args.ports)
        paths = _parse_paths(args.paths)
        if args.port is not None and not (1 <= args.port <= 65535):
            raise ValidationError("--port deve estar entre 1 e 65535.")
        if args.threads < 1 or args.threads > 500:
            raise ValidationError("--threads deve estar entre 1 e 500.")
        if args.max_js_scripts < 1 or args.max_js_scripts > 100:
            raise ValidationError("--max-js-scripts deve estar entre 1 e 100.")
        if not (0 < args.port_timeout <= 60):
            raise ValidationError("--port-timeout deve estar entre 0 e 60 segundos.")
        if not (0 < args.http_timeout <= 120):
            raise ValidationError("--http-timeout deve estar entre 0 e 120 segundos.")
    except ValidationError as exc:
        print_banner(__version__)
        error(str(exc))
        return 2

    options = ScanOptions(
        ports=ports,
        port_timeout=args.port_timeout,
        http_timeout=args.http_timeout,
        dns_timeout=args.dns_timeout,
        max_workers=args.threads,
        scheme=args.scheme,
        http_port=args.port,
        paths=paths,
        user_agent=args.user_agent,
        skip_ports=args.skip_ports,
        skip_files=args.skip_files,
        skip_http=args.skip_http,
        check_tls=getattr(args, "check_tls", False) or getattr(args, "deep", False),
        check_robots=getattr(args, "check_robots", False) or getattr(args, "deep", False),
        check_javascript=getattr(args, "js_analysis", False) or getattr(args, "deep", False),
        max_js_scripts=args.max_js_scripts,
        skip_exposure=getattr(args, "skip_exposure", False),
    )

    # 3) Banner, aviso ético, plano e confirmação.
    print_banner(__version__)
    display_ethical_notice()
    _print_plan(target.host, options, args.output)

    if not request_confirmation(target.host, assume_yes=args.yes):
        print()
        warn("Execução cancelada pelo usuário. Nenhuma requisição foi enviada ao alvo.")
        return 1

    # 4) Execução.
    print()
    report = ReconReport(
        target=target.host,
        started_at=utc_now(),
        tool_version=__version__,
    )

    def progress(stage: str, message: str) -> None:
        # Mensagens discretas de progresso; o resultado detalhado vem depois.
        if stage == "dns":
            status_line(f"▸ {message}", style="dim")

    exit_code = 0
    try:
        run_recon(target, report, options=options, progress=progress)
        clear_status_line()
    except KeyboardInterrupt:
        clear_status_line()
        report.interrupted = True
        warn("Interrupção recebida (Ctrl+C). Gerando relatório com os dados coletados...")
        exit_code = 130
    except AutoReconError as exc:
        clear_status_line()
        error(str(exc))
        report.errors.append(str(exc))
        exit_code = 1
    except Exception as exc:  # pragma: no cover - guarda-chuva
        clear_status_line()
        error(f"Erro inesperado: {type(exc).__name__}: {exc}")
        report.errors.append(f"{type(exc).__name__}: {exc}")
        exit_code = 1

    report.finished_at = utc_now()

    if getattr(args, "baseline", None):
        report.new_findings = new_findings_since(report, args.baseline)

    # Se a varredura de portas foi interrompida internamente (Ctrl+C durante
    # uma thread), o relatório é marcado e o código de saída vira 130.
    if report.interrupted and exit_code == 0:
        warn("Coleta interrompida antes do fim (Ctrl+C). Relatório contém dados parciais.")
        exit_code = 130

    # 5) Exibição dos resultados.
    print()
    show_dns_result(report)
    if not options.skip_http:
        show_http_result(report)
    if not options.skip_ports:
        show_ports_result(report)
    if not options.skip_files and not options.skip_http:
        show_files_result_human(report)
    show_javascript_result(report)
    show_offensive_result(report)

    # 6) Relatório.
    report_path: Optional[str] = None
    try:
        path = write_report(report, args.output, args.output_file)
        report_path = str(path)
    except ReportError as exc:
        error(str(exc))
        report.errors.append(str(exc))
        exit_code = exit_code or 1

    if getattr(args, "json_output", None):
        try:
            json_path = write_json_report(report, args.output, args.json_output)
            ok(f"JSON salvo em: {json_path}")
        except ReportError as exc:
            error(str(exc))
            report.errors.append(str(exc))
            exit_code = exit_code or 1

    show_summary(report, report_path)

    # 7) Dica final.
    print()
    print(colorize("  Dica: abra o relatório em um visualizador Markdown (VS Code, GitHub, Typora).", "dim"))
    print(colorize("  Lembrete: use estas informações apenas no escopo da autorização recebida.", "dim"))
    print()
    return exit_code


def _print_usage_guide() -> int:
    """Exibe um guia amigável quando o CLI é chamado sem subcomando."""
    print_banner(__version__)
    display_ethical_notice()
    print(colorize("  Uso:", "bold"))
    print("    python -m autorecon scan <alvo> [opções]")
    print("    python -m autorecon tls <alvo> [--port 443]")
    print("    python -m autorecon exposure <alvo> [--ports ...]")
    print("    python -m autorecon fingerprint <alvo>")
    print("    python -m autorecon robots <alvo>")
    print()
    print(colorize("  Exemplos:", "bold"))
    print("    python -m autorecon scan example.com")
    print("    python -m autorecon scan 127.0.0.1 --ports 80,443,8080")
    print("    python -m autorecon scan https://lab.local --output reports/")
    print("    python -m autorecon tls example.com --port 443")
    print("    python -m autorecon exposure 127.0.0.1 --ports 22,80,443,3306,6379")
    print()
    print(colorize("  Opções úteis:", "bold"))
    print("    --ports 80,443,8080      Lista de portas a testar")
    print("    --scheme https           Testa apenas um esquema")
    print("    --output DIR             Diretório do relatório Markdown")
    print("    --skip-ports / --skip-files / --skip-http")
    print("    --check-tls / --check-robots / --skip-exposure")
    print("    --yes                    Pula a confirmação (automação autorizada)")
    print("    --help                   Ajuda completa")
    print()
    return 0


def _confirm_and_parse(target_repr: str, args: argparse.Namespace) -> tuple[bool, Optional[Target], int]:
    """Valida o alvo e pede confirmação para os comandos dedicados."""
    try:
        target = parse_target(target_repr)
    except ValidationError as exc:
        print_banner(__version__)
        error(str(exc))
        return False, None, 2
    print_banner(__version__)
    display_ethical_notice()
    if not request_confirmation(target.host, assume_yes=getattr(args, "yes", False)):
        print()
        warn("Execução cancelada pelo usuário. Nenhuma requisição foi enviada ao alvo.")
        return False, target, 1
    return True, target, 0


def run_tls(args: argparse.Namespace) -> int:
    """Subcomando ``tls``: inspeciona o certificado TLS de um host."""
    configure_terminal(use_color=False if getattr(args, "no_color", False) else None)
    ok_confirm, target, code = _confirm_and_parse(args.target, args)
    if not ok_confirm or target is None:
        return code
    if not (1 <= args.port <= 65535):
        error("--port deve estar entre 1 e 65535.")
        return 2
    section("Certificado TLS")
    result = check_tls(target.host, port=args.port, timeout=args.timeout)
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        return 0 if not result.error else 1
    if result.error:
        error(f"Falha ao inspecionar TLS: {result.error}")
        return 1
    kv("Host", f"{result.host}:{result.port}")
    kv("Protocolo", result.protocol or "—")
    kv("Cifra", result.cipher or "—")
    kv("Subject", result.subject or "—")
    kv("Issuer", result.issuer or "—")
    kv("SANs", ", ".join(result.subject_alt_names) or "—")
    kv("Válido até", result.not_after or "—")
    if result.days_to_expiry is not None:
        kv("Dias para expirar", str(result.days_to_expiry))
    return 0


def run_exposure(args: argparse.Namespace) -> int:
    """Subcomando ``exposure``: cruza portas abertas com serviços sensíveis."""
    configure_terminal(use_color=False if getattr(args, "no_color", False) else None)
    ok_confirm, target, code = _confirm_and_parse(args.target, args)
    if not ok_confirm or target is None:
        return code
    try:
        ports = _parse_ports(args.ports)
        if not (0 < args.port_timeout <= 60):
            raise ValidationError("--port-timeout deve estar entre 0 e 60 segundos.")
        if not (1 <= args.threads <= 500):
            raise ValidationError("--threads deve estar entre 1 e 500.")
    except ValidationError as exc:
        error(str(exc))
        return 2
    section("Exposição de serviços")
    from .scanners import resolve_target, scan_ports

    if target.is_ip:
        host = target.host
    else:
        try:
            dns = resolve_target(target, timeout=DEFAULT_DNS_TIMEOUT)
        except AutoReconError as exc:
            error(str(exc))
            return 1
        host = dns.all_ips[0] if dns.all_ips else target.host
    scan = scan_ports(
        host,
        ports=ports,
        timeout=args.port_timeout,
        max_workers=args.threads,
        progress=False,
    )
    exposures = analyze_exposure([p.port for p in scan.open_ports])
    if args.json:
        print(json.dumps([e.to_dict() for e in exposures], ensure_ascii=False, indent=2))
        return 0
    if not exposures:
        info("Nenhum serviço sensível encontrado nas portas testadas.")
        return 0
    for exp in exposures:
        warn(f"{exp.port}/tcp — {exp.service} (severidade {exp.severity})")
        bullet(exp.vector, indent=4)
    return 0


def run_fingerprint(args: argparse.Namespace) -> int:
    """Subcomando ``fingerprint``: identificação passiva de tecnologias."""
    configure_terminal(use_color=False if getattr(args, "no_color", False) else None)
    ok_confirm, target, code = _confirm_and_parse(args.target, args)
    if not ok_confirm or target is None:
        return code
    section("Fingerprint passivo")
    _probes, analyses = collect_http(
        target,
        timeout=args.timeout,
        scheme=args.scheme,
        port=args.port,
        user_agent=args.user_agent,
    )
    fp = detect_tech(analyses)
    if args.json:
        print(json.dumps(fp.to_dict(), ensure_ascii=False, indent=2))
        return 0
    if fp.server:
        kv("Server", fp.server)
    if fp.powered_by:
        kv("X-Powered-By", fp.powered_by)
    if fp.via:
        kv("Via", fp.via)
    if fp.generator:
        kv("Generator", fp.generator)
    if fp.technologies:
        kv("Tecnologias", ", ".join(fp.technologies))
    else:
        info("Nenhuma tecnologia identificada pelos cabeçalhos.")
    return 0


def run_robots(args: argparse.Namespace) -> int:
    """Subcomando ``robots``: lê /robots.txt e lista caminhos Disallow."""
    configure_terminal(use_color=False if getattr(args, "no_color", False) else None)
    ok_confirm, target, code = _confirm_and_parse(args.target, args)
    if not ok_confirm or target is None:
        return code
    label = "robots.txt"
    section(label)
    scheme = args.scheme or "https"
    result = check_robots_disclosure(
        target,
        scheme=scheme,
        port=args.port,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        return 0 if not result.error else 1
    if result.error:
        warn(f"Falha ao ler robots.txt: {result.error}")
        return 1
    if not result.present:
        info("robots.txt não encontrado (ou status diferente de 200).")
        return 0
    if result.disallowed_paths:
        warn(f"{len(result.disallowed_paths)} caminho(s) Disallow listado(s):")
        for path in result.disallowed_paths:
            bullet(path, indent=2)
    else:
        ok("robots.txt presente, sem caminhos Disallow relevantes.")
    return 0


def run_password_audit(args: argparse.Namespace) -> int:
    """Audita uma senha sem rede e sem registrar seu conteúdo."""
    configure_terminal(use_color=False if getattr(args, "no_color", False) else None)
    password = args.password if args.password is not None else getpass.getpass("Senha (não será exibida): ")
    result = audit_password(password)
    policy = evaluate_password_policy(password)
    if args.json:
        payload = result.to_dict()
        payload["policy"] = policy.to_dict()
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        section("Auditoria local de senha")
        kv("Tamanho", str(result.length))
        kv("Pontuação", str(result.score))
        kv("Classificação", "FRACA" if result.weak else "ADEQUADA")
        if result.findings:
            warn("Pontos encontrados: " + ", ".join(result.findings))
        else:
            ok("Nenhum problema básico encontrado.")
    return 0 if not result.weak else 1


def run_candidates(args: argparse.Namespace) -> int:
    """Gera candidatos somente em memória, com limite obrigatório."""
    if not 1 <= args.limit <= 1000:
        error("--limit deve estar entre 1 e 1000.")
        return 2
    try:
        values = list(generate_candidates(args.alphabet, args.min_length, args.max_length, args.limit))
    except ValueError as exc:
        error(str(exc))
        return 2
    if args.json:
        print(json.dumps({"count": len(values), "candidates": values}, ensure_ascii=False, indent=2))
    else:
        for value in values:
            print(value)
        info(f"{len(values)} candidato(s) gerado(s) em memória; nenhum alvo foi acessado.")
    return 0


def run_lockout_test_command(args: argparse.Namespace) -> int:
    """Executa o simulador local de lockout/rate limit."""
    try:
        candidates = generate_candidates(args.alphabet, args.min_length, args.max_length, args.limit)
        policy = RateLimitPolicy(args.max_attempts, args.initial_delay, args.backoff_factor, args.max_delay)
        result = run_lockout_test(
            lambda candidate: candidate == args.accepted_candidate if args.accepted_candidate is not None else False,
            candidates,
            policy,
        )
    except (ValueError, TypeError) as exc:
        error(str(exc))
        return 2
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        section("Simulação local de lockout/rate limit")
        kv("Tentativas", str(result.attempts))
        kv("Candidato aceito", "sim" if result.accepted else "não")
        kv("Bloqueio detectado", "sim" if result.locked_out else "não")
        kv("Rate limit detectado", "sim" if result.rate_limited else "não")
        info("Simulação offline concluída; nenhum serviço externo foi acessado.")
    return 0


def run_auth_sim_command(args: argparse.Namespace) -> int:
    """Executa um autenticador mock sem rede, sockets ou credenciais reais."""
    try:
        candidates = [item for item in args.candidates.split(",") if item]
        policy = RateLimitPolicy(args.max_attempts, args.initial_delay, args.backoff_factor, args.max_delay)
        mock_auth = LocalMockAuthenticator(
            args.accepted_candidate,
            lockout_after=args.lockout_after,
            rate_limit_after=args.rate_limit_after,
        )
        result = run_lockout_test(mock_auth, candidates, policy)
    except (ValueError, TypeError) as exc:
        error(str(exc))
        return 2
    payload = result.to_dict()
    payload["offline"] = True
    payload["mock_attempts"] = mock_auth.attempts
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        section("Simulação offline de autenticação")
        kv("Tentativas", str(result.attempts))
        kv("Aceitou candidato", "sim" if result.accepted else "não")
        kv("Lockout", "detectado" if result.locked_out else "não detectado")
        kv("Rate limit", "detectado" if result.rate_limited else "não detectado")
        info("Nenhuma rede, URL ou credencial real foi utilizada.")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Ponto de entrada do CLI. Retorna o código de saída do processo."""
    configure_terminal()
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse sai com 2 em erro de argumentos e 0 em --help/--version.
        return int(exc.code) if isinstance(exc.code, int) else 0

    if args.command is None:
        return _print_usage_guide()

    if args.command == "scan":
        try:
            return run_scan(args)
        except KeyboardInterrupt:
            clear_status_line()
            print()
            warn("Interrompido pelo usuário antes de iniciar a coleta.")
            return 130

    handlers = {
        "tls": run_tls,
        "exposure": run_exposure,
        "fingerprint": run_fingerprint,
        "robots": run_robots,
        "password-audit": run_password_audit,
        "candidates": run_candidates,
        "lockout-test": run_lockout_test_command,
        "auth-sim": run_auth_sim_command,
    }
    handler = handlers.get(args.command or "")
    if handler is not None:
        try:
            return handler(args)
        except KeyboardInterrupt:
            clear_status_line()
            print()
            warn("Interrompido pelo usuário.")
            return 130

    parser.print_help()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
