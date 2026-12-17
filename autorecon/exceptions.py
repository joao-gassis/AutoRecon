"""Exceções específicas do AutoRecon.

Cada exceção carrega uma mensagem pensada para ser exibida ao usuário final,
evitando vazar tracebacks em erros previsíveis (entrada inválida, timeouts,
falhas de rede etc.).
"""


class AutoReconError(Exception):
    """Classe base para todos os erros previsíveis do AutoRecon."""


class ValidationError(AutoReconError):
    """Entrada inválida fornecida pelo usuário (ex.: alvo malformado)."""


class TargetResolutionError(AutoReconError):
    """Não foi possível resolver o DNS do alvo."""


class NetworkError(AutoReconError):
    """Falha de rede genérica durante uma coleta (timeout, conexão recusada)."""


class ReportError(AutoReconError):
    """Falha ao gerar ou gravar o relatório Markdown."""
