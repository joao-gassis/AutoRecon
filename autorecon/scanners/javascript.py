"""Coleta passiva e limitada de JavaScript.

O módulo analisa somente HTML/JS obtido de páginas same-origin já alcançadas.
Não executa JavaScript, não envia parâmetros de teste e não acessa hosts
externos descobertos no código.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urljoin, urlsplit

from ..config import DEFAULT_HTTP_TIMEOUT, USER_AGENT
from ..http_util import http_request
from ..models import EndpointObservation, JavascriptScanResult, SchemeProbe
from ..target import Target

_SCRIPT_RE = re.compile(r"<script\b[^>]*\bsrc=[\"']([^\"']+)[\"']", re.I)
_INLINE_RE = re.compile(r"<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.I | re.S)
_URL_RE = re.compile(r"(?P<quote>[\"'`])(?P<value>(?:https?://[^\"'`\s]+|/[^\"'`\s<>]{1,240}))(?P=quote)")
_ROUTE_RE = re.compile(r"(?P<quote>[\"'`])(?P<value>/(?:api|graphql|admin|auth|oauth|saml|internal|v[0-9]+|swagger|openapi|actuator|debug)[^\"'`\s<>]{0,220})(?P=quote)", re.I)
_SECRET_RE = re.compile(
    r"(?i)(?:api[_-]?key|access[_-]?token|client[_-]?secret|secret[_-]?key|authorization)"
    r"\s*[:=]\s*[\"']?([A-Za-z0-9_./+=:-]{12,})"
)
_AWS_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")


def _same_origin(url: str, origin: str) -> bool:
    return (urlsplit(url).hostname or "").lower() == (urlsplit(origin).hostname or "").lower()


def _classify(url: str) -> tuple[list[str], str]:
    parsed = urlsplit(url)
    value = (parsed.path + "?" + parsed.query).lower()
    categories: list[str] = []
    if any(x in value for x in ("login", "signin", "auth", "oauth", "saml", "token")):
        categories.append("autenticação")
    if any(x in value for x in ("redirect", "return", "next", "url", "callback", "redirect_uri")):
        categories.append("redirecionamento/URL")
    if any(x in value for x in ("file", "path", "download", "template", "include")):
        categories.append("arquivo/caminho")
    if any(x in value for x in ("id", "user", "account", "order", "item")):
        categories.append("acesso por identificador")
    if any(x in value for x in ("search", "query", "filter", "q=", "term")):
        categories.append("entrada/busca")
    priority = "Alta" if {"autenticação", "acesso por identificador"} <= set(categories) else "Média" if categories else "Baixa"
    return categories, priority


def _parameters(url: str) -> list[str]:
    return sorted({key for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)})


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "[redacted]"
    return value[:4] + "…" + value[-4:]


def scan_javascript(
    target: Target,
    probes: list[SchemeProbe],
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    max_scripts: int = 12,
    max_bytes_per_script: int = 256 * 1024,
    user_agent: str = USER_AGENT,
) -> JavascriptScanResult:
    """Analisa scripts referenciados por páginas alcançadas, com limites."""
    result = JavascriptScanResult()
    seen_scripts: set[str] = set()
    seen_endpoints: set[str] = set()
    origins = [probe.final_url or probe.url for probe in probes if probe.reachable]

    for origin in origins:
        page = http_request("GET", origin, timeout=timeout, max_bytes=max_bytes_per_script, user_agent=user_agent)
        if page.error:
            result.errors.append(f"{origin}: {page.error}")
            continue
        script_urls = [urljoin(origin, item) for item in _SCRIPT_RE.findall(page.body)]
        blocks = _INLINE_RE.findall(page.body)
        result.inline_blocks += len(blocks)
        sources = [(origin, block) for block in blocks]
        for script_url in script_urls[:max_scripts]:
            if script_url in seen_scripts or not _same_origin(script_url, origin):
                domain = urlsplit(script_url).hostname
                if domain and domain.lower() != (urlsplit(origin).hostname or "").lower():
                    result.internal_domains.append(domain.lower())
                continue
            seen_scripts.add(script_url)
            script = http_request("GET", script_url, timeout=timeout, max_bytes=max_bytes_per_script, user_agent=user_agent)
            result.scripts_checked += 1
            if script.error:
                result.errors.append(f"{script_url}: {script.error}")
                continue
            sources.append((script_url, script.body))

        for source, body in sources:
            candidates = [match.group("value") for match in _URL_RE.finditer(body)]
            candidates.extend(match.group("value") for match in _ROUTE_RE.finditer(body))
            for candidate in candidates:
                endpoint = urljoin(source, candidate)
                if not _same_origin(endpoint, origin):
                    domain = urlsplit(endpoint).hostname
                    if domain:
                        result.internal_domains.append(domain.lower())
                    continue
                normalized = endpoint.split("#", 1)[0]
                if normalized in seen_endpoints:
                    continue
                seen_endpoints.add(normalized)
                categories, priority = _classify(normalized)
                result.endpoints.append(
                    EndpointObservation(
                        url=normalized,
                        source=source,
                        parameter_names=_parameters(normalized),
                        categories=categories,
                        priority=priority,
                        evidence="rota ou URL literal encontrada em JavaScript/HTML; validar manualmente",
                    )
                )

            for pattern, label in ((_SECRET_RE, "possível segredo nomeado"), (_AWS_RE, "possível chave AWS"), (_JWT_RE, "possível JWT")):
                for match in pattern.finditer(body):
                    raw = match.group(1) if label == "possível segredo nomeado" else match.group(0)
                    result.secret_indicators.append({"kind": label, "source": source, "value": _redact(raw)})

    result.internal_domains = sorted(set(result.internal_domains))
    result.secret_indicators = list({(item["kind"], item["source"], item["value"]): item for item in result.secret_indicators}.values())
    return result
