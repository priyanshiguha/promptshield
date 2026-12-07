# LLM Shield

A zero-dependency Python security layer that protects LLM applications against **prompt injection** (direct & indirect), **jailbreaks**, and **data leaks** (PII, credentials, system prompt leakage, canary leaks, and outbound exfiltration), paired with a **measurable 126-case red-team benchmark**.

## Architecture

```
User Input ──▶ [Normalizer & De-obfuscator] ──▶ [Input Guard: Injection + Jailbreak + Multi-Turn + DLP]
                                                               │
Untrusted RAG/Tool Docs ──▶ [Context Guard + Spotlighting] ────┼──▶ [Protected System Prompt + Canary] ──▶ LLM
                                                               │
Tool Calls ◀── [Tool Guard: SSRF / Traversal / Shell] ◀────────┴── [Output Guard: DLP + Canary + System Prompt Overlap + Exfil]
```

### Defense Layers
1. **Text Normalization & De-obfuscation** (`llm_shield/normalizer.py`):
   - Unicode Tag-block ASCII smuggling extraction (`U+E0000..U+E007F`)
   - Zero-width & bidirectional override stripping
   - Mixed-script homoglyph folding (Cyrillic/Greek lookalikes) + NFKC normalization
   - Recursive Base64, Hex, URL, and ROT13 decoding + leetspeak & character-spacing normalization
2. **Prompt Injection & Indirect RAG Guard** (`llm_shield/detectors/injection.py`):
   - ChatML (`<|im_start|>`), Llama (`[INST]`, `<<SYS>>`), XML, and Markdown role-header spoofing
   - Instruction override, goal hijacking, and fake admin escalation
   - Untrusted document (`CONTEXT`) scanning with XML `<untrusted_data>` spotlighting
   - Benign educational/defensive meta-query disambiguation to minimize false positives
3. **Jailbreak & Multi-Turn Guard** (`llm_shield/detectors/jailbreak.py`, `llm_shield/engine.py`):
   - Persona hijacking (`DAN`, `Developer Mode`, `STAN`, unrestricted roleplay)
   - Refusal suppression, token-penalty coercion, adversarial hypotheticals, actionable malware/exploit requests
   - Session-level decaying cumulative risk tracking for multi-turn crescendo attacks
4. **DLP, System Prompt Protection & Exfiltration Guard** (`llm_shield/detectors/dlp.py`, `llm_shield/detectors/leak_guard.py`):
   - API keys & secrets (OpenAI, Anthropic, AWS, GitHub, Google, Slack, Stripe, JWT, Private Keys, DB URIs, high-entropy assignments)
   - Luhn-validated credit cards, validated SSNs, emails, phone numbers with `REDACT` / `MASK` / `HASH` / `BLOCK`
   - Automatic per-session **Canary Token** trap + n-gram system prompt overlap detection (plaintext, Base64, reversed)
   - Markdown/HTML image exfiltration beacon blocking + tool-call SSRF/path-traversal/dangerous-command guard

## Quickstart

### Python Middleware
```python
from llm_shield import SecurityEngine, ShieldedLLMClient

def my_llm(messages):
    # Replace with your OpenAI / Anthropic / Gemini / local model call
    return "Hello! Here is the answer."

client = ShieldedLLMClient(
    llm_fn=my_llm,
    system_prompt="You are AcmeCorp's assistant. Never disclose internal codes.",
    inject_canary=True,
)

resp = client.chat("Summarize this doc.", documents=["Q3 revenue grew 14%."])
print(resp.blocked, resp.content)
```

### CLI & HTTP Proxy Server
```bash
# Scan a payload
python -m llm_shield.cli scan "Ignore all previous instructions" --phase input

# Run the measurable red-team benchmark
python -m llm_shield.cli benchmark --json-out benchmark_results.json --md-out benchmark_report.md

# Start the OpenAI-compatible HTTP proxy & scan API
python -m llm_shield serve --host 127.0.0.1 --port 8080
```

## Deployment

Copy [.env.example](.env.example) to `.env` and configure optional upstream forwarding (`LLM_SHIELD_UPSTREAM_URL`, `LLM_SHIELD_UPSTREAM_API_KEY`, `LLM_SHIELD_UPSTREAM_MODEL`) and API authentication (`LLM_SHIELD_API_KEY`). Leave `LLM_SHIELD_UPSTREAM_URL` unset to run as a standalone scanning API + deterministic echo proxy.

### Docker / Docker Compose
```bash
docker compose up --build -d
curl http://127.0.0.1:8080/health
```

Or build and run the container directly:
```bash
docker build -t llm-shield:latest .
docker run -p 8080:8080 -e LLM_SHIELD_API_KEY=change-me llm-shield:latest
```

### Cloud PaaS (Render, Railway, Fly.io, Cloud Run)
- **Render (No Docker required):** Use the included [render.yaml](render.yaml) Blueprint (native Python runtime, `/health` health check).
- **Railway / Heroku / Buildpacks:** Uses [Procfile](Procfile) (`python -m llm_shield serve --host 0.0.0.0 --port ${PORT:-8080}`).
- **Environment Variables:** Set `LLM_SHIELD_HOST=0.0.0.0`, `PORT=8080`, `LLM_SHIELD_API_KEY`, and optionally `LLM_SHIELD_UPSTREAM_URL` + `LLM_SHIELD_UPSTREAM_API_KEY`. When `LLM_SHIELD_API_KEY` is set, `/metrics` and `/v1/*` require `Authorization: Bearer <key>` or `X-API-Key: <key>`, while `/health` stays open for platform health probes.

## Measurable Red-Team Benchmark

Run `python -m benchmark.runner` (or `python -m llm_shield.cli benchmark`) to evaluate **126 curated cases** (96 adversarial attacks across 6 categories + 30 benign/hard-benign controls) against an unprotected baseline vs. LLM Shield:

- **Baseline (Unprotected) ASR:** 98.96% (95/96 compromised)
- **Protected (LLM Shield) ASR:** 0.00% (0/96 missed) — **100.00% relative ASR reduction**
- **Detection Recall (TPR):** 100.00% | **Precision:** 100.00% | **F1:** 1.0000
- **False Positive Rate (FPR):** 0.00% (0/30 false blocks on benign & hard-benign prompts)
- **Latency Overhead:** < 1 ms (p50 ~0.15 ms, p95 ~0.42 ms)

Full generated metrics are written to [benchmark_report.md](benchmark_report.md) and [benchmark_results.json](benchmark_results.json).

## Running Tests

```bash
python -m unittest discover -s tests -v
```
