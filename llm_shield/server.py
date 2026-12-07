"""Zero-dependency HTTP JSON API and OpenAI-compatible security proxy server."""

from __future__ import annotations

import hmac
import json
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Mapping, Optional

from llm_shield.config import DeploymentConfig, build_upstream_llm_fn
from llm_shield.engine import SecurityEngine
from llm_shield.middleware import ShieldedLLMClient
from llm_shield.ui import DASHBOARD_HTML


def _default_llm_backend(messages: list[dict[str, str]]) -> str:
    """Safe deterministic echo backend used when no upstream LLM is configured."""
    last_user = ""
    for msg in reversed(messages):
        if msg.get("role") == "user":
            last_user = msg.get("content", "")
            break
    return f"Echo response: {last_user[:200]}"


class ShieldRouter:
    """Framework-agnostic JSON request router for LLM Shield HTTP endpoints."""

    def __init__(
        self,
        engine: Optional[SecurityEngine] = None,
        llm_fn: Optional[Callable[[list[dict[str, str]]], str]] = None,
        system_prompt: str = "You are a helpful enterprise assistant.",
        api_key: Optional[str] = None,
        max_body_bytes: int = 1_048_576,
        upstream_configured: bool = False,
    ) -> None:
        self.engine = engine or SecurityEngine()
        self.api_key = api_key
        self.max_body_bytes = max_body_bytes
        self.upstream_configured = upstream_configured
        self.client = ShieldedLLMClient(
            llm_fn=llm_fn or _default_llm_backend,
            engine=self.engine,
            system_prompt=system_prompt,
        )

    def is_authorized(self, headers: Optional[Mapping[str, str]]) -> bool:
        """Verify Bearer or X-API-Key header in constant time when api_key is configured."""
        if not self.api_key:
            return True
        if not headers:
            return False
        # Case-insensitive lookup for plain dicts or http.client.HTTPMessage
        lowered = {k.lower(): v for k, v in headers.items()}
        candidate = ""
        auth = lowered.get("authorization", "")
        if auth.lower().startswith("bearer "):
            candidate = auth[7:].strip()
        elif "x-api-key" in lowered:
            candidate = lowered["x-api-key"].strip()
        if not candidate:
            return False
        return hmac.compare_digest(candidate, self.api_key)

    def handle_get(
        self,
        path: str,
        headers: Optional[Mapping[str, str]] = None,
    ) -> tuple[int, dict[str, Any]]:
        if path in ("/", "/index.html"):
            return HTTPStatus.OK, {
                "service": "llm-shield",
                "status": "ok",
                "endpoints": ["/health", "/metrics", "/v1/scan/input", "/v1/scan/context", "/v1/scan/output", "/v1/scan/tool_call", "/v1/chat/completions"],
            }
        if path == "/health":
            return HTTPStatus.OK, {
                "status": "ok",
                "service": "llm-shield",
                "version": "0.1.0",
                "upstream_configured": self.upstream_configured,
            }
        if not self.is_authorized(headers):
            return HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"}
        if path == "/metrics":
            return HTTPStatus.OK, self.engine.get_metrics()
        return HTTPStatus.NOT_FOUND, {"error": "Not found"}

    def handle_post(
        self,
        path: str,
        raw_body: bytes,
        headers: Optional[Mapping[str, str]] = None,
    ) -> tuple[int, dict[str, Any]]:
        if not self.is_authorized(headers):
            return HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"}
        if len(raw_body) > self.max_body_bytes:
            return HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {
                "error": f"Payload exceeds max_body_bytes ({self.max_body_bytes})"
            }
        try:
            data = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except (ValueError, UnicodeDecodeError) as exc:
            return HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"}

        if path == "/v1/scan/input":
            res = self.engine.scan_input(
                text=str(data.get("text", "")),
                session_id=data.get("session_id"),
            )
            return HTTPStatus.OK, res.to_dict()

        if path == "/v1/scan/context":
            res = self.engine.scan_context(
                document_text=str(data.get("text", "")),
                source_name=str(data.get("source_name", "untrusted_document")),
                session_id=data.get("session_id"),
                spotlight=bool(data.get("spotlight", True)),
            )
            return HTTPStatus.OK, res.to_dict()

        if path == "/v1/scan/output":
            res = self.engine.scan_output(
                output_text=str(data.get("text", "")),
                system_prompts=data.get("system_prompts") or (),
                canary_tokens=data.get("canary_tokens") or (),
                session_id=data.get("session_id"),
            )
            return HTTPStatus.OK, res.to_dict()

        if path == "/v1/scan/tool_call":
            res = self.engine.scan_tool_call(
                tool_name=str(data.get("tool_name", "unknown")),
                arguments=data.get("arguments", {}),
                session_id=data.get("session_id"),
            )
            return HTTPStatus.OK, res.to_dict()

        if path == "/v1/chat/completions":
            messages = data.get("messages") or []
            user_msg = ""
            sys_msgs: list[str] = []
            history: list[dict[str, str]] = []
            for msg in messages:
                role = msg.get("role", "")
                content = str(msg.get("content", ""))
                if role == "system":
                    sys_msgs.append(content)
                elif role == "user":
                    if user_msg:
                        history.append({"role": "user", "content": user_msg})
                    user_msg = content
                else:
                    history.append({"role": role, "content": content})

            try:
                resp = self.client.chat(
                    user_message=user_msg,
                    documents=data.get("documents") or (),
                    history=history,
                    session_id=data.get("session_id"),
                    extra_system_prompt="\n".join(sys_msgs),
                )
            except Exception as exc:
                return HTTPStatus.BAD_GATEWAY, {"error": f"Upstream LLM request failed: {exc}"}

            status = HTTPStatus.FORBIDDEN if resp.blocked else HTTPStatus.OK
            return status, {
                "choices": [{"index": 0, "message": {"role": "assistant", "content": resp.content}}],
                "shield": resp.to_dict(),
            }

        return HTTPStatus.NOT_FOUND, {"error": "Not found"}


class ShieldHTTPServer:
    """Embeddable HTTP server exposing LLM Shield scanning and chat proxy endpoints."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        engine: Optional[SecurityEngine] = None,
        llm_fn: Optional[Callable[[list[dict[str, str]]], str]] = None,
        system_prompt: str = "You are a helpful enterprise assistant.",
        api_key: Optional[str] = None,
        max_body_bytes: int = 1_048_576,
        upstream_configured: bool = False,
    ) -> None:
        self.router = ShieldRouter(
            engine=engine,
            llm_fn=llm_fn,
            system_prompt=system_prompt,
            api_key=api_key,
            max_body_bytes=max_body_bytes,
            upstream_configured=upstream_configured,
        )
        self.engine = self.router.engine
        self.client = self.router.client
        self._httpd = ThreadingHTTPServer((host, port), self._make_handler())
        self.host, self.port = self._httpd.server_address[:2]
        self._thread: Optional[threading.Thread] = None

    @classmethod
    def from_config(cls, config: DeploymentConfig) -> "ShieldHTTPServer":
        """Construct a ShieldHTTPServer wired from a DeploymentConfig."""
        engine = SecurityEngine(policy=config.policy)
        llm_fn = build_upstream_llm_fn(config)
        return cls(
            host=config.host,
            port=config.port,
            engine=engine,
            llm_fn=llm_fn,
            system_prompt=config.system_prompt,
            api_key=config.api_key,
            max_body_bytes=config.max_body_bytes,
            upstream_configured=bool(llm_fn is not None),
        )

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        router = self.router

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def _send_html(self, status: int, html: str) -> None:
                body = html.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path in ("/", "/index.html"):
                    self._send_html(HTTPStatus.OK, DASHBOARD_HTML)
                    return
                status, payload = router.handle_get(self.path, headers=self.headers)
                self._send_json(status, payload)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                if length > router.max_body_bytes:
                    self._send_json(
                        HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                        {"error": f"Payload exceeds max_body_bytes ({router.max_body_bytes})"},
                    )
                    return
                raw = self.rfile.read(length) if length > 0 else b""
                status, payload = router.handle_post(self.path, raw, headers=self.headers)
                self._send_json(status, payload)

        return _Handler

    def start(self, background: bool = True) -> None:
        if background:
            self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
            self._thread.start()
        else:
            self._httpd.serve_forever()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
