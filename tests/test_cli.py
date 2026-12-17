"""Testes de integração do CLI (subprocesso ``python -m autorecon``)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.helpers import DemoServer, run_cli


class TestCli(unittest.TestCase):
    def test_password_audit_command_json(self):
        proc = run_cli(["password-audit", "--password", "senha", "--json", "--no-color"])
        self.assertEqual(proc.returncode, 1)
        self.assertIn('"weak": true', proc.stdout)

    def test_candidates_command_is_bounded(self):
        proc = run_cli(["candidates", "--alphabet", "ab", "--min-length", "1", "--max-length", "2", "--limit", "3", "--json"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn('"count": 3', proc.stdout)

    def test_lockout_test_command_runs_offline(self):
        proc = run_cli(["lockout-test", "--accepted-candidate", "ab", "--json"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn('"accepted": true', proc.stdout)

    def test_no_args_shows_usage_and_ethical_notice(self):
        proc = run_cli([])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("AVISO DE USO ÉTICO", proc.stdout)
        self.assertIn("python -m autorecon scan", proc.stdout)

    def test_version(self):
        proc = run_cli(["--version"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("autorecon 1.0.0", proc.stdout)

    def test_invalid_target_exit_code_2(self):
        proc = run_cli(["scan", "bad host"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("espaços", proc.stdout)

    def test_invalid_ports_exit_code_2(self):
        proc = run_cli(["scan", "example.com", "--ports", "abc"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Porta inválida", proc.stdout)

    def test_cancel_at_confirmation_sends_nothing(self):
        proc = run_cli(["scan", "127.0.0.1", "--no-color"], input_text="nao\n")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("cancelada", proc.stdout.lower())
        self.assertNotIn("Relatório salvo", proc.stdout)

    def test_full_scan_with_confirmation(self):
        with DemoServer() as srv, tempfile.TemporaryDirectory() as tmp:
            proc = run_cli(
                [
                    "scan",
                    "127.0.0.1",
                    "--port", str(srv.port),
                    "--scheme", "http",
                    "--ports", str(srv.port),
                    "--paths", "/robots.txt,/.well-known/security.txt",
                    "--output", tmp,
                    "--output-file", "relatorio_teste.md",
                    "--http-timeout", "5",
                    "--no-color",
                ],
                input_text="sim\n",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("AVISO DE USO ÉTICO", proc.stdout)
            self.assertIn("Resolução DNS", proc.stdout)
            self.assertIn("Relatório salvo", proc.stdout)

            report = Path(tmp) / "relatorio_teste.md"
            self.assertTrue(report.exists())
            content = report.read_text(encoding="utf-8")
            self.assertIn("# Relatório de Reconhecimento — AutoRecon", content)
            self.assertIn(srv.base_url, content)
            self.assertIn("/robots.txt", content)

    def test_yes_flag_skips_confirmation_and_color_option_no_ambiguity(self):
        with DemoServer() as srv, tempfile.TemporaryDirectory() as tmp:
            proc = run_cli(
                [
                    "scan", "127.0.0.1",
                    "--port", str(srv.port),
                    "--scheme", "http",
                    "--ports", str(srv.port),
                    "--skip-files",
                    "--output", tmp,
                    "--yes",
                    "--no-color",
                ],
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("Relatório salvo", proc.stdout)
            self.assertEqual(len(list(Path(tmp).glob("autorecon_*.md"))), 1)

    def test_options_help_lists_port(self):
        proc = run_cli(["scan", "--help"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--port", proc.stdout)
        self.assertIn("--no-color", proc.stdout)


if __name__ == "__main__":
    unittest.main()
