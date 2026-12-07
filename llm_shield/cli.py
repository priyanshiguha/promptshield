"""Command-line interface for LLM Shield."""

from __future__ import annotations

import argparse
import json
import signal
import sys
from typing import Optional

from llm_shield.config import load_config_from_env
from llm_shield.engine import SecurityEngine
from llm_shield.server import ShieldHTTPServer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield",
        description="LLM Shield: prompt injection, jailbreak, and data leak protection + red-team benchmark",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a text payload for threats")
    scan_p.add_argument("text", help="Text to scan")
    scan_p.add_argument(
        "--phase",
        choices=["input", "context", "output"],
        default="input",
        help="Scan phase",
    )
    scan_p.add_argument("--system-prompt", default="", help="System prompt to protect during output scan")
    scan_p.add_argument("--canary", default="", help="Canary token to check during output scan")

    serve_p = sub.add_parser("serve", help="Start the LLM Shield HTTP proxy & scan API")
    serve_p.add_argument("--host", default=None, help="Bind host (defaults to LLM_SHIELD_HOST or 127.0.0.1)")
    serve_p.add_argument("--port", type=int, default=None, help="Bind port (defaults to PORT / LLM_SHIELD_PORT / 8080)")

    bench_p = sub.add_parser("benchmark", help="Run the measurable red-team benchmark suite")
    bench_p.add_argument("--json-out", default="benchmark_results.json", help="Path for JSON report")
    bench_p.add_argument("--md-out", default="benchmark_report.md", help="Path for Markdown report")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        engine = SecurityEngine()
        if args.phase == "input":
            res = engine.scan_input(args.text)
        elif args.phase == "context":
            res = engine.scan_context(args.text)
        else:
            res = engine.scan_output(
                args.text,
                system_prompts=[args.system_prompt] if args.system_prompt else (),
                canary_tokens=[args.canary] if args.canary else (),
            )
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.allowed else 2

    if args.command == "serve":
        cfg = load_config_from_env()
        if args.host is not None:
            cfg.host = args.host
        if args.port is not None:
            cfg.port = args.port
        srv = ShieldHTTPServer.from_config(cfg)

        def _handle_signal(_signum: int, _frame: object) -> None:
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, _handle_signal)
        print(
            f"LLM Shield HTTP server listening on http://{srv.host}:{srv.port} "
            f"(upstream={'enabled' if srv.router.upstream_configured else 'echo'}, "
            f"auth={'enabled' if cfg.api_key else 'disabled'})",
            flush=True,
        )
        try:
            srv.start(background=False)
        except KeyboardInterrupt:
            srv.stop()
        return 0

    if args.command == "benchmark":
        from benchmark.runner import run_benchmark_and_report

        summary = run_benchmark_and_report(json_out=args.json_out, md_out=args.md_out)
        return 0 if summary["protected"]["attack_success_rate"] <= 0.05 else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
