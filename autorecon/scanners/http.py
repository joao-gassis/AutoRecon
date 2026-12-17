"""Etapa 2 — Análise de cabeçalhos HTTP/HTTPS.

Coleta:

1. Sonda inicial em ``https://`` e ``http://`` (o usuário pode fixar apenas um
   esquema via ``--scheme``).
2. Identificação do servidor web (``Server``, ``X-Powered-By`` etc.).
3. Avaliação dos cabeçalhos de segurança importantes, indicando presença,
   ausência, valor e mitigação.
4. Verificação persistente de sinais de vazamento de informação.
"""

from __future__ import annotations

import re
from typing import Optional

from ..config import (
    DEFAULT_HTTP_TIMEOUT,
    INFO_DISCLOSURE_HEADERS,
    SECURITY_HEADERS,
)
from ..models import HeaderAnalysis, HeaderFinding, SchemeProbe
from ..target import Target
from ..http_util import HttpResult, http_request


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _extract_title(body: str) -> Optional[str]:
    """Extrai o conteúdo de ``<title>`` do corpo HTML, se existir."""
    if not body:
        return None
    match = _TITLE_RE.search(body)
    if not match:
        return None
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title or None


def _probe_from_result(scheme: str, result: HttpResult) -> SchemeProbe:
    """Converte um :class:`HttpResult` em :class:`SchemeProbe`."""
    accessible = result.error is None and result.status_code is not None
    title = _extract_title(result.body) if scheme == "https" or result.body else None
    # Para HTTP também tentamos extrair título.
    if title is None and result.body:
        title = _extract_title(result.body)
    return SchemeProbe(
        scheme=scheme,
        url=result.url,
        reachable=accessible,
        status_code=result.status_code,
        reason=result.reason,
        final_url=result.final_url,
        redirect_chain=result.redirect_chain or [],
        headers=dict(result.headers or {}),
        body_snippet=(result.body or "")[:500],
        title=title,
        error=result.error,
        elapsed_ms=result.elapsed_ms,
    )


def probe_scheme(
    target: Target,
    scheme: str,
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    port: int | None = None,
    path: str = "/",
    user_agent: str | None = None,
) -> SchemeProbe:
    """Faz uma sonda HEAD/GET em ``scheme://host[:porta]/caminho``."""
    host_for_url = target.host
    if ":" in host_for_url and not host_for_url.startswith("["):
        host_for_url = f"[{host_for_url}]"  # IPv6 literal na URL

    chosen_port = port if port is not None else target.port_hint
    if chosen_port is not None:
        url = f"{scheme}://{host_for_url}:{chosen_port}{path}"
    else:
        url = f"{scheme}://{host_for_url}{path}"

    kwargs = {"timeout": timeout}
    if user_agent:
        kwargs["user_agent"] = user_agent

    # HEAD primeiro (leve). Se o servidor não responder bem, tenta GET.
    head_result = http_request("HEAD", url, **kwargs)
    if (
        head_result.error is None
        and head_result.status_code is not None
        and head_result.status_code not in (405, 501)  # HEAD não implementado
    ):
        probe = _probe_from_result(scheme, head_result)
        # HEAD usualmente não traz o corpo; buscamos GET para extrair o <title>.
        if not probe.body_snippet:
            get_result = http_request("GET", url, **kwargs)
            if get_result.error is None and get_result.status_code is not None:
                return _probe_from_result(scheme, get_result)
        return probe

    # Fallback: GET (também cobre servidores que recusam HEAD).
    get_result = http_request("GET", url, **kwargs)
    return _probe_from_result(scheme, get_result)


def analyze_headers(probe: SchemeProbe) -> HeaderAnalysis:
    """Avalia os cabeçalhos de segurança e vazamentos de uma resposta.

    A análise é estática: apenas compara a presença dos cabeçalhos da lista
    configureável ``SECURITY_HEADERS`` com a resposta observada.
    """
    analysis = HeaderAnalysis(
        scheme=probe.scheme,
        url=probe.url,
        status_code=probe.status_code,
        raw_headers=dict(probe.headers),
        error=probe.error,
    )

    if not probe.reachable:
        analysis.error = probe.error or "resposta HTTP ausente"
        return analysis

    for header_name, severity, recommendation in SECURITY_HEADERS:
        key = header_name.lower()
        value = probe.headers.get(key)
        present = value is not None and value.strip() != ""
        note = ""
        if present and header_name == "Strict-Transport-Security":
            # HSTS só faz sentido em HTTPS; em HTTP informe o achado.
            if probe.scheme == "http":
                note = "Presente, mas a página foi servida via HTTP"
        if present and header_name == "Content-Security-Policy":
            if "unsafe-inline" in (value or "").lower() or "unsafe-eval" in (value or "").lower():
                note = "CSP contém diretivas 'unsafe-*'"
        analysis.findings.append(
            HeaderFinding(
                header=header_name,
                present=present,
                value=value.strip() if present and value else None,
                severity_if_missing=severity,
                recommendation=recommendation,
                note=note,
            )
        )

    # Cabeçalhos que revelam tecnologia/versão.
    for key in INFO_DISCLOSURE_HEADERS:
        value = probe.headers.get(key)
        if value and value.strip():
            analysis.info_disclosure[key] = value.strip()

    return analysis


def collect_http(
    target: Target,
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    scheme: Optional[str] = None,
    port: int | None = None,
    user_agent: str | None = None,
) -> tuple[list[SchemeProbe], list[HeaderAnalysis]]:
    """Executa a etapa 2 completa: sondagem + análise de cabeçalhos.

    Args:
        target: Alvo validado.
        timeout: Timeout por requisição.
        scheme: Se fornecido (``http``/``https``), testa apenas esse esquema.
        port: Porta explícita para a sondagem (padrão: porta da URL ou do esquema).
        user_agent: User-Agent customizado.

    Returns:
        ``(probes, analyses)`` — sondas por esquema e análise de cabeçalhos
        correspondente (em ``https`` primeiro, quando aplicável).
    """
    schemes = [scheme] if scheme else ["https", "http"]
    probes: list[SchemeProbe] = []
    analyses: list[HeaderAnalysis] = []

    for current_scheme in schemes:
        probe = probe_scheme(
            target,
            current_scheme,
            timeout=timeout,
            port=port,
            user_agent=user_agent,
        )
        probes.append(probe)
        analyses.append(analyze_headers(probe))

    return probes, analyses
