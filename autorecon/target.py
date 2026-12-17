"""Representação e validação do alvo.

Aceitamos três formatos de entrada:

* **Hostname**: ``example.com`` or ``lab.local``
* **IPv4/IPv6 literal**: ``127.0.0.1`` or ``::1``
* **URL**: ``https://example.com:8443/path`` (o esquema e a porta são
  preservados como dica para a análise HTTP, mas a resolução é feita no host).

A validação é intencionalmente estrita para evitar injeção de hosts maliciosos
em consultas DNS, sockets ou URLs montadas manualmente.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import List
from urllib.parse import urlsplit

from .exceptions import ValidationError

# Rótulo de hostname RFC 1123: 1-63 chars, letras/dígitos/hífen, sem hífen
# nas pontas. O hostname completo tem no máximo 253 caracteres.
_HOSTNAME_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
                          r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$")


@dataclass(frozen=True)
class Target:
    """Alvo normalizado.

    Attributes:
        raw: Texto exatamente como o usuário digitou.
        host: Hostname ou literal IP (sem esquema/porta/caminho).
        port_hint: Porta explicitada pelo usuário na URL, se houver.
        scheme_hint: Esquema explicitado pelo usuário (``http``/``https``).
        path_hint: Caminho da URL original, se houver.
    """

    raw: str
    host: str
    port_hint: int | None = None
    scheme_hint: str | None = None
    path_hint: str | None = None
    is_ip: bool = field(default=False)

    def __str__(self) -> str:  # pragma: no cover - cosmético
        return self.host


def _normalize(raw: str) -> str:
    return raw.strip()


def parse_target(value: str) -> Target:
    """Valida e normaliza a entrada do usuário em um :class:`Target`.

    Raises:
        ValidationError: Se a entrada estiver vazia, tiver caracteres
            inválidos ou não representar um hostname/IP plausível.
    """
    raw = _normalize(value)
    if not raw:
        raise ValidationError("Alvo vazio. Informe um domínio, IP ou URL.")

    # Rejeita caracteres de controle/espaços internos.
    if any(ch.isspace() for ch in raw):
        raise ValidationError("O alvo não pode conter espaços em branco.")

    scheme_hint: str | None = None
    port_hint: int | None = None
    path_hint: str | None = None

    # Se houver "://", tratamos como URL.
    candidate = raw
    if "://" in raw:
        parts = urlsplit(raw)
        scheme_hint = parts.scheme.lower() if parts.scheme else None
        if scheme_hint not in (None, "http", "https"):
            raise ValidationError(
                f"Esquema não suportado: {scheme_hint!r}. Use apenas http ou https."
            )
        candidate = parts.hostname or ""
        try:
            port_hint = parts.port
        except ValueError as exc:
            raise ValidationError(f"Porta inválida na URL: {parts.netloc!r}") from exc
        path_hint = parts.path or "/"
    else:
        # Sem esquema: aceitamos "host:porta" apenas se a porta for numérica.
        if ":" in raw:
            maybe_host, _, maybe_port = raw.partition(":")
            if maybe_port.isdigit():
                candidate = maybe_host
                port_hint = int(maybe_port)
            else:
                # Pode ser um IPv6 literal sem colchetes (ex.: "::1").
                candidate = raw

    if port_hint is not None and not (1 <= port_hint <= 65535):
        raise ValidationError("A porta deve estar entre 1 e 65535.")

    # Remove colchetes de IPv6 literal.
    candidate = candidate.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]

    if not candidate:
        raise ValidationError("Não foi possível extrair um host válido do alvo.")

    # Tenta interpretar como IP literal (v4 ou v6).
    try:
        ip_obj = ipaddress.ip_address(candidate)
        host = str(ip_obj)
        return Target(
            raw=raw,
            host=host,
            port_hint=port_hint,
            scheme_hint=scheme_hint,
            path_hint=path_hint,
            is_ip=True,
        )
    except ValueError:
        pass

    # IDN (domínios com acentos -> punycode) para validar corretamente.
    try:
        ascii_host = candidate.encode("idna").decode("ascii")
    except (UnicodeError, ValueError) as exc:
        raise ValidationError(f"Hostname inválido (IDN): {candidate!r}") from exc

    ascii_host = ascii_host.rstrip(".").lower()
    if not ascii_host or not _HOSTNAME_RE.match(ascii_host):
        raise ValidationError(
            f"Hostname inválido: {candidate!r}. Use um domínio como "
            f"'example.com' ou um IP como '192.0.2.10'."
        )

    # Validação adicional: não aceitamos TLD apenas numérico (evita confusão
    # com IP malformado, ex.: "1.2.3").
    labels: List[str] = ascii_host.split(".")
    if labels[-1].isdigit():
        raise ValidationError(
            f"Hostname inválido: {candidate!r}. Um TLD não pode ser numérico."
        )
    for label in labels:
        if not _HOSTNAME_LABEL_RE.match(label):
            raise ValidationError(f"Rótulo de hostname inválido: {label!r}")

    return Target(
        raw=raw,
        host=ascii_host,
        port_hint=port_hint,
        scheme_hint=scheme_hint,
        path_hint=path_hint,
        is_ip=False,
    )


def split_lines(value: str | None) -> list[str]:
    """Converte uma lista separada por vírgula/espacos em itens limpos."""
    if not value:
        return []
    cleaned = re.split(r"[\s,]+", value.strip())
    return [item for item in cleaned if item]
