"""Testes do tratamento de interrupção (Ctrl+C) durante a coleta."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from autorecon import cli
from autorecon.models import ReconReport, utc_now
from autorecon.recon import ScanOptions, run_recon
from autorecon.scanners import ports as ports_module
from autorecon.target import parse_target

from tests.helpers import DemoServer


def _raise_interrupt(host, port, timeout):
    raise KeyboardInterrupt()


class TestInterruptHandling(unittest.TestCase):
    def test_scan_ports_returns_partial_result_on_interrupt(self):
        with DemoServer() as srv:
            with mock.patch.object(ports_module, "_scan_one", _raise_interrupt):
                scan = ports_module.scan_ports(
                    "127.0.0.1", ports=[srv.port, srv.port + 1], timeout=0.3, progress=False
                )
            self.assertTrue(scan.interrupted)
            self.assertIn("interrompida", scan.method)
            self.assertEqual(scan.open_ports, [])

    def test_run_recon_marks_report_interrupted(self):
        with DemoServer() as srv:
            target = parse_target(f"http://127.0.0.1:{srv.port}")
            report = ReconReport(target=target.host, started_at=utc_now())
            with mock.patch.object(ports_module, "_scan_one", _raise_interrupt), \
                    contextlib.redirect_stdout(io.StringIO()):
                run_recon(
                    target,
                    report,
                    options=ScanOptions(
                        ports=[srv.port],
                        scheme="http",
                        http_timeout=3,
                        skip_files=True,
                    ),
                )
            self.assertTrue(report.interrupted)
            self.assertIsNotNone(report.port_scan)
            self.assertTrue(report.port_scan.interrupted)
            # As etapas anteriores (DNS + HTTP) continuam no relatório.
            self.assertIsNotNone(report.dns)
            self.assertTrue(report.http_probes and report.http_probes[0].reachable)

    def test_cli_writes_partial_report_on_interrupt(self):
        with DemoServer() as srv, tempfile.TemporaryDirectory() as tmp:
            argv = [
                "scan", "127.0.0.1",
                "--port", str(srv.port),
                "--scheme", "http",
                "--ports", str(srv.port),
                "--skip-files",
                "--output", tmp,
                "--output-file", "interrompido.md",
                "--yes",
                "--no-color",
            ]
            out = io.StringIO()
            with mock.patch.object(ports_module, "_scan_one", _raise_interrupt), \
                    contextlib.redirect_stdout(out):
                code = cli.main(argv)

            report = Path(tmp) / "interrompido.md"
            self.assertTrue(report.exists())
            text = report.read_text(encoding="utf-8")
            self.assertIn("interrompida", text)
            self.assertIn("Resolução DNS", text)
            self.assertIn("Status:** ⚠️ execução interrompida", text)
            self.assertEqual(code, 130)


if __name__ == "__main__":
    unittest.main()
