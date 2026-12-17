"""Testes defensivos de autenticação, executados somente em callbacks locais.

Este módulo não conhece URLs, sockets ou protocolos de autenticação. O chamador
fornece um callback de laboratório, permitindo testar lockout e rate limit sem
transformar o AutoRecon em um cliente de força bruta contra serviços.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from itertools import product
from time import monotonic, sleep
from typing import Callable, Iterable, Iterator

DEFAULT_COMMON_PASSWORDS = frozenset(
    {"123456", "123456789", "password", "senha", "qwerty", "admin", "letmein"}
)


@dataclass(frozen=True)
class PasswordAuditResult:
    """Resultado de uma auditoria local sem expor a senha."""

    length: int
    score: int
    weak: bool
    findings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {"length": self.length, "score": self.score, "weak": self.weak, "findings": list(self.findings)}


@dataclass(frozen=True)
class RateLimitPolicy:
    """Limites rígidos para testes de um autenticador de laboratório."""

    max_attempts: int = 5
    initial_delay: float = 0.0
    backoff_factor: float = 2.0
    max_delay: float = 5.0

    def __post_init__(self) -> None:
        if self.max_attempts < 1 or self.max_attempts > 100:
            raise ValueError("max_attempts deve estar entre 1 e 100")
        if self.initial_delay < 0 or self.max_delay < 0:
            raise ValueError("os atrasos não podem ser negativos")
        if self.backoff_factor < 1:
            raise ValueError("backoff_factor deve ser >= 1")


@dataclass
class LockoutTestResult:
    """Resultado agregado sem guardar candidatos nem senhas testadas."""

    attempts: int = 0
    accepted: bool = False
    locked_out: bool = False
    rate_limited: bool = False
    elapsed_ms: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "attempts": self.attempts,
            "accepted": self.accepted,
            "locked_out": self.locked_out,
            "rate_limited": self.rate_limited,
            "elapsed_ms": self.elapsed_ms,
            "errors": self.errors,
        }


def audit_password(password: str, common_passwords: Iterable[str] = DEFAULT_COMMON_PASSWORDS) -> PasswordAuditResult:
    """Avalia uma senha localmente; não faz consultas externas nem registra o valor."""
    if not isinstance(password, str):
        raise TypeError("password deve ser str")
    findings: list[str] = []
    score = 0
    lowered = password.casefold()
    common = {item.casefold() for item in common_passwords}
    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        findings.append("curta")
    if any(c.islower() for c in password): score += 1
    else: findings.append("sem_letra_minuscula")
    if any(c.isupper() for c in password): score += 1
    else: findings.append("sem_letra_maiuscula")
    if any(c.isdigit() for c in password): score += 1
    else: findings.append("sem_digito")
    if any(not c.isalnum() for c in password): score += 1
    else: findings.append("sem_simbolo")
    if lowered in common: findings.append("senha_comum")
    if len(set(password)) <= max(1, len(password) // 3): findings.append("muitos_caracteres_repetidos")
    return PasswordAuditResult(len(password), score, bool(findings) or score < 4, tuple(findings))


def generate_candidates(alphabet: str, min_length: int, max_length: int, limit: int = 1000) -> Iterator[str]:
    """Gera candidatos apenas para testes offline e limitados de laboratório."""
    if not alphabet or min_length < 1 or max_length < min_length or limit < 1:
        raise ValueError("alfabeto, comprimentos e limite inválidos")
    if len(set(alphabet)) != len(alphabet):
        raise ValueError("alphabet não pode conter caracteres repetidos")
    produced = 0
    for size in range(min_length, max_length + 1):
        for chars in product(alphabet, repeat=size):
            if produced >= limit: return
            yield "".join(chars)
            produced += 1


def run_lockout_test(
    authenticate: Callable[[str], bool | str],
    candidates: Iterable[str],
    policy: RateLimitPolicy = RateLimitPolicy(),
    *,
    sleep_fn: Callable[[float], None] = sleep,
) -> LockoutTestResult:
    """Executa um teste limitado contra callback local/mock."""
    result = LockoutTestResult()
    started = monotonic()
    delay = policy.initial_delay
    for candidate in candidates:
        if result.attempts >= policy.max_attempts: break
        if delay: sleep_fn(delay)
        try:
            outcome = authenticate(candidate)
        except Exception as exc:
            result.errors.append(type(exc).__name__)
            break
        result.attempts += 1
        if outcome is True:
            result.accepted = True
            break
        if outcome == "locked_out":
            result.locked_out = True
            break
        if outcome == "rate_limited":
            result.rate_limited = True
            break
        delay = min(policy.max_delay, delay * policy.backoff_factor if delay else policy.initial_delay)
    result.elapsed_ms = int((monotonic() - started) * 1000)
    return result
