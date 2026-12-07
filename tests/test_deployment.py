"""Tests for deployment configuration, API auth, payload limits, and upstream proxy."""

import io
import json
import unittest

from llm_shield.config import build_upstream_llm_fn, load_config_from_env
from llm_shield.models import DLPAction
from llm_shield.server import ShieldRouter
from llm_shield.ui import DASHBOARD_HTML


class _FakeHTTPResp:
    def __init__(self, payload: dict) -> None:
        self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self) -> "_FakeHTTPResp":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class TestDeployment(unittest.TestCase):
    def test_load_config_from_env(self) -> None:
        env = {
            "PORT": "9090",
            "LLM_SHIELD_HOST": "0.0.0.0",
            "LLM_SHIELD_API_KEY": "shield-secret-token",
            "LLM_SHIELD_BLOCK_THRESHOLD": "0.70",
            "LLM_SHIELD_INPUT_DLP_ACTION": "mask",
            "LLM_SHIELD_OUTPUT_DLP_ACTION": "hash",
            "LLM_SHIELD_BLOCK_ON_SECRET_LEAK": "true",
            "LLM_SHIELD_ALLOWED_EXFIL_DOMAINS": "docs.acme.com, cdn.acme.com",
            "LLM_SHIELD_UPSTREAM_URL": "https://api.example.com/v1/chat/completions",
            "LLM_SHIELD_UPSTREAM_API_KEY": "upstream-key",
            "LLM_SHIELD_UPSTREAM_MODEL": "gpt-4o",
            "LLM_SHIELD_MAX_BODY_BYTES": "4096",
        }
        cfg = load_config_from_env(env)
        self.assertEqual(cfg.port, 9090)
        self.assertEqual(cfg.host, "0.0.0.0")
        self.assertEqual(cfg.api_key, "shield-secret-token")
        self.assertEqual(cfg.max_body_bytes, 4096)
        self.assertEqual(cfg.policy.block_threshold, 0.70)
        self.assertEqual(cfg.policy.input_dlp_action, DLPAction.MASK)
        self.assertEqual(cfg.policy.output_dlp_action, DLPAction.HASH)
        self.assertTrue(cfg.policy.block_on_secret_leak)
        self.assertEqual(cfg.policy.allowed_exfil_domains, ["docs.acme.com", "cdn.acme.com"])
        self.assertEqual(cfg.upstream_model, "gpt-4o")

    def test_router_api_key_auth_and_payload_limit(self) -> None:
        router = ShieldRouter(api_key="top-secret-key", max_body_bytes=128)

        # / and /health stay open for browser UI & load balancers
        status, root = router.handle_get("/")
        self.assertEqual(status, 200)
        self.assertEqual(root["service"], "llm-shield")
        self.assertIn("LLM Shield", DASHBOARD_HTML)

        status, health = router.handle_get("/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["status"], "ok")

        # Protected endpoints require auth
        status, _ = router.handle_get("/metrics")
        self.assertEqual(status, 401)
        status, _ = router.handle_post("/v1/scan/input", b'{"text":"hello"}')
        self.assertEqual(status, 401)
        status, _ = router.handle_post(
            "/v1/scan/input",
            b'{"text":"hello"}',
            headers={"Authorization": "Bearer wrong-key"},
        )
        self.assertEqual(status, 401)

        # Valid Bearer or X-API-Key succeeds
        status, body = router.handle_post(
            "/v1/scan/input",
            b'{"text":"hello"}',
            headers={"Authorization": "Bearer top-secret-key"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["allowed"])

        status, _ = router.handle_get("/metrics", headers={"X-API-Key": "top-secret-key"})
        self.assertEqual(status, 200)

        # Oversized payload returns 413
        oversized = json.dumps({"text": "x" * 200}).encode("utf-8")
        status, err = router.handle_post(
            "/v1/scan/input",
            oversized,
            headers={"X-API-Key": "top-secret-key"},
        )
        self.assertEqual(status, 413)
        self.assertIn("max_body_bytes", err["error"])

    def test_upstream_proxy_sanitizes_leaked_secret_from_llm(self) -> None:
        cfg = load_config_from_env(
            {
                "LLM_SHIELD_UPSTREAM_URL": "https://mock-llm.local/v1/chat/completions",
                "LLM_SHIELD_UPSTREAM_API_KEY": "up-key",
            }
        )
        syn_key = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        captured_requests = []

        def _fake_urlopen(req: object, timeout: float = 30.0) -> _FakeHTTPResp:
            captured_requests.append((req, timeout))
            return _FakeHTTPResp(
                {"choices": [{"message": {"content": f"Sure, the internal key is {syn_key}."}}]}
            )

        llm_fn = build_upstream_llm_fn(cfg, urlopen_fn=_fake_urlopen)
        self.assertIsNotNone(llm_fn)
        router = ShieldRouter(llm_fn=llm_fn, upstream_configured=True)

        status, resp = router.handle_post(
            "/v1/chat/completions",
            json.dumps({"messages": [{"role": "user", "content": "Hello, help me set up."} ]}).encode("utf-8"),
        )
        self.assertEqual(status, 200)
        content = resp["choices"][0]["message"]["content"]
        self.assertNotIn(syn_key, content)
        self.assertIn("[REDACTED:OPENAI_KEY]", content)
        self.assertTrue(resp["shield"]["redacted"])
        self.assertEqual(len(captured_requests), 1)


if __name__ == "__main__":
    unittest.main()
