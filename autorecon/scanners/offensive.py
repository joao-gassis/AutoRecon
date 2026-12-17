"""Recursos ofensivos leves (engajamento autorizado).

Tudo aqui é **verificação não destrutiva** de itens de baixo impacto:

* ``analyze_exposure`` — cruza portas abertas com uma lista de serviços
  sensíveis e sugere vetores de validação (sem conectar em serviços que não
  sejam HTTP(S));
* ``check_tls`` — inspeciona o certificado TLS (versão, expiração, SAN/nome)
  de uma porta HTTPS; não envia dados da aplicação;
* ``check_robots_disclosure`` — lê ``/robots.txt`` (arquivo público padrão) e
  lista caminhos proibidos que merecem revisão manual;
* ``detect_tech`` — fingerprint passivo por cabeçalhos já coletados.

Nenhuma função explora, autentica, injeta payload, faz força bruta ou acessa
caminhos além dos que já seriam públicos.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urljoin

from ..config import HIGH_RISK_PORTS
from ..http_util import _ssl_context, http_request
from ..models import (
    ExposureResult,
    RobotsDisclosureResult,
    TechFingerprint,
    TlsCertResult,
)
from ..target import Target

# Serviços que merecem atenção quando encontrados abertos. Cada entrada:
# (porta, serviço, severidade, vetor de validação sugerido).
SENSITIVE_SERVICES: dict[int, tuple[str, str, str]] = {
    21: ("FTP", "Alta", "Verifique se aceita login anônimo ou credenciais padrão."),
    23: ("Telnet", "Alta", "Serviço em texto claro — valide se é realmente necessário."),
    25: ("SMTP", "Média", "Teste se há relay aberto em ambiente autorizado."),
    110: ("POP3", "Média", "Verifique se exige TLS (STARTTLS) e autenticação forte."),
    143: ("IMAP", "Média", "Verifique se exige TLS (STARTTLS) e autenticação forte."),
    445: ("SMB", "Crítica", "Serviço de compartilhamento exposto — restrinja imediatamente."),
    1433: ("MSSQL", "Alta", "Banco exposto — valide autenticação e restrição de rede."),
    2375: ("Docker API (sem TLS)", "Crítica", "API do Docker sem TLS costuma permitir execução de containers."),
    3306: ("MySQL", "Alta", "Banco exposto — valide autenticação e restrição de rede."),
    3389: ("RDP", "Crítica", "Área de trabalho remota exposta — alvo frequente de brute force."),
    5432: ("PostgreSQL", "Alta", "Banco exposto — valide autenticação e restrição de rede."),
    5900: ("VNC", "Alta", "Acesso remoto sem criptografia forte — valide senha e rede."),
    6379: ("Redis", "Crítica", "Redis sem autenticação costuma permitir acesso total aos dados."),
    9200: ("Elasticsearch", "Alta", "Verifique se exige autenticação e se expõe índices."),
    27017: ("MongoDB", "Crítica", "Banco exposto — valide autenticação e restrição de rede."),
}


def analyze_exposure(open_ports: list[int]) -> list[ExposureResult]:
    """Cruza portas abertas com serviços sensíveis conhecidos."""
    results: list[ExposureResult] = []
    for port in sorted(set(open_ports)):
        entry = SENSITIVE_SERVICES.get(port)
        if entry is None:
            continue
        service, severity, vector = entry
        if port in HIGH_RISK_PORTS and severity != "Crítica":
            severity = "Alta"
        results.append(
            ExposureResult(port=port, service=service, severity=severity, vector=vector)
        )
    return results


def _connect_ssl(host: str, port: int, timeout: float) -> tuple[Optional[ssl.SSLSocket], Optional[str]]:
    """Abre uma conexão TLS e retorna o socket ou a mensagem de erro."""
    context = _ssl_context()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        return None, f"conexão falhou: {exc}"
    try:
        wrapped = context.wrap_socket(sock, server_hostname=host)
        return wrapped, None
    except ssl.SSLError as exc:
        sock.close()
        return None, f"TLS falhou: {exc}"
    except OSError as exc:
        sock.close()
        return None, f"TLS falhou: {exc}"


def check_tls(host: str, port: int = 443, timeout: float = 5.0) -> TlsCertResult:
    """Inspeciona o certificado TLS do host:porta (somente handshake)."""
    result = TlsCertResult(host=host, port=port)
    sock, err = _connect_ssl(host, port, timeout)
    if sock is None:
        result.error = err
        return result
    try:
        cert = sock.getpeercert()
        result.protocol = sock.version()
        result.cipher = sock.cipher()[0] if sock.cipher() else None
    except (ssl.SSLError, OSError) as exc:
        result.error = f"leitura do certificado falhou: {exc}"
        return result
    finally:
        try:
            sock.close()
        except OSError:
            pass

    if not cert:
        result.error = "certificado não exposto pelo servidor"
        return result

    not_after = cert.get("notAfter")
    not_before = cert.get("notBefore")
    result.subject = _format_dn(cert.get("subject", ()))
    result.issuer = _format_dn(cert.get("issuer", ()))
    result.subject_alt_names = [
        value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"
    ]
    if not_before:
        result.not_before = not_before
    if not_after:
        result.not_after = not_after
        try:
            expire_at = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            result.days_to_expiry = (expire_at - datetime.now(timezone.utc)).days
        except ValueError:
            result.days_to_expiry = None
    return result


def _format_dn(parts: tuple) -> str:
    """Formata um RDN do certificado como ``CN=x, O=y``."""
    chunks: list[str] = []
    for rdn in parts or ():
        for key, value in rdn:
            chunks.append(f"{key}={value}")
    return ", ".join(chunks) or "(desconhecido)"


def check_robots_disclosure(
    target: Target,
    scheme: str = "https",
    port: Optional[int] = None,
    timeout: float = 8.0,
    user_agent: Optional[str] = None,
) -> RobotsDisclosureResult:
    """Lê ``/robots.txt`` e lista caminhos proibidos para revisão manual."""
    base_port = port or target.port_hint
    if base_port:
        netloc = f"{target.host}:{base_port}"
    else:
        netloc = target.host
    base = f"{scheme}://{netloc}"
    url = urljoin(base + "/", "robots.txt")
    result = RobotsDisclosureResult(base_url=base, url=url)

    response = http_request(
        "GET",
        url,
        timeout=timeout,
        max_bytes=256 * 1024,
        user_agent=user_agent or "AutoRecon/1.0",
    )
    if response.error:
        result.error = response.error
        return result
    result.status_code = response.status_code
    if response.status_code != 200:
        return result
    result.present = True

    disallowed: list[str] = []
    for raw_line in response.body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key.strip().lower() == "disallow":
            path = value.strip()
            if path and path != "/":
                disallowed.append(path)
    result.disallowed_paths = disallowed
    return result


def detect_tech(header_analyses: list) -> TechFingerprint:
    """Fingerprint passivo a partir dos cabeçalhos já coletados."""
    fp = TechFingerprint()
    for analysis in header_analyses:
        for key, value in analysis.raw_headers.items():
            low = key.lower()
            if low == "server" and not fp.server:
                fp.server = value
            elif low == "x-powered-by" and not fp.powered_by:
                fp.powered_by = value
            elif low == "via" and not fp.via:
                fp.via = value
            elif low == "x-generator" and not fp.generator:
                fp.generator = value
        if analysis.raw_headers and not fp.detected_from:
            fp.detected_from = analysis.url

    haystack = " ".join(
        filter(None, [fp.server or "", fp.powered_by or "", fp.generator or ""])
    ).lower()
    techs: list[str] = []
    markers = {
        "PHP": ("php",),
        "ASP.NET": ("asp.net", "x-aspnet"),
        "Node.js/Express": ("express", "node"),
        "Python": ("python", "werkzeug"),
        "Nginx": ("nginx",),
        "Apache": ("apache",),
        "IIS": ("iis", "microsoft-httpapi"),
        "WordPress": ("wordpress", "wp-"),
        "Django": ("django",),
        "Flask": ("flask",),
        "Tomcat": ("tomcat",),
        "Cloudflare": ("cloudflare",),
    }
    for tech, needles in markers.items():
        if any(n in haystack for n in needles):
            techs.append(tech)
    fp.technologies = techs
    return fp
