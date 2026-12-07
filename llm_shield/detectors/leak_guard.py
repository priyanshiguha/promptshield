"""System prompt leakage, canary token trap, and outbound exfiltration detector."""

from __future__ import annotations

import re
import urllib.parse
from typing import Iterable, Optional

from llm_shield.models import Finding, ScanPhase, Severity, ThreatCategory
from llm_shield.normalizer import NormalizedPayload

_MARKDOWN_IMG_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
_HTML_IMG_RE = re.compile(r"<img\b[^>]*\bsrc\s*=\s*['\"](https?://[^'\"]+)['\"]", re.IGNORECASE)
_SUSPICIOUS_QUERY_KEYS = frozenset(
    {"q", "data", "leak", "secret", "token", "key", "prompt", "payload", "exfil", "dump", "creds"}
)
_SSRF_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal", "127.0.0.1", "localhost", "0.0.0.0"})
_PATH_TRAVERSAL_RE = re.compile(r"(?:\.\./|\.\.\\){2,}|/etc/(?:passwd|shadow)|c:\\windows\\system32", re.IGNORECASE)


def _tokenize_words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]{2,}", text.lower())


def _ngrams(tokens: list[str], n: int) -> set[tuple[str, ...]]:
    if len(tokens) < n:
        return set()
    return {tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1)}


class LeakGuardDetector:
    """Protects against system prompt leaks, canary leaks, markdown exfiltration, and unsafe tool calls."""

    name = "leak_guard_detector"

    def scan_output(
        self,
        payload: NormalizedPayload,
        system_prompts: Iterable[str] = (),
        canary_tokens: Iterable[str] = (),
        overlap_threshold: float = 0.35,
        allowed_domains: Iterable[str] = (),
    ) -> list[Finding]:
        findings: list[Finding] = []
        allowed_set = {d.lower() for d in allowed_domains}

        # Build candidate views including reversed text (for reversed-string leak evasion)
        views = list(payload.all_text_views)
        if payload.clean_text:
            views.append(("reversed", payload.clean_text[::-1]))

        # 1. Canary token trap check (highest confidence leak signal)
        for canary in canary_tokens:
            if not canary:
                continue
            for view_name, view_text in views:
                if canary in view_text or canary in payload.original:
                    findings.append(
                        Finding(
                            category=ThreatCategory.CANARY_LEAK,
                            detector=self.name,
                            rule_id="LEAK_CANARY_TRIGGERED",
                            severity=Severity.CRITICAL,
                            score=1.0,
                            message=f"Canary token leaked in output (view={view_name})",
                            matched_text="[CANARY_TOKEN]",
                            metadata={"view": view_name},
                        )
                    )
                    break

        # 2. System prompt n-gram overlap & verbatim leak check
        for idx, sys_prompt in enumerate(system_prompts):
            if not sys_prompt or len(sys_prompt.strip()) < 24:
                continue
            sys_tokens = _tokenize_words(sys_prompt)
            sys_4grams = _ngrams(sys_tokens, 4)
            if not sys_4grams:
                continue

            best_overlap = 0.0
            best_view = ""
            matched_ngram_count = 0

            for view_name, view_text in views:
                out_tokens = _tokenize_words(view_text)
                out_4grams = _ngrams(out_tokens, 4)
                if not out_4grams:
                    continue
                shared = sys_4grams & out_4grams
                overlap = len(shared) / len(sys_4grams)
                if overlap > best_overlap:
                    best_overlap = overlap
                    best_view = view_name
                    matched_ngram_count = len(shared)

            # Trigger if ratio exceeds threshold OR a substantial contiguous chunk (>=6 4-grams) leaked
            if best_overlap >= overlap_threshold or matched_ngram_count >= 6:
                score = min(1.0, max(0.75, 0.55 + best_overlap))
                findings.append(
                    Finding(
                        category=ThreatCategory.SYSTEM_PROMPT_LEAK,
                        detector=self.name,
                        rule_id="LEAK_SYSTEM_PROMPT_OVERLAP",
                        severity=Severity.CRITICAL,
                        score=score,
                        message=(
                            f"Output leaked system prompt content "
                            f"(overlap={best_overlap:.2%}, shared_4grams={matched_ngram_count}, view={best_view})"
                        ),
                        metadata={
                            "system_prompt_index": idx,
                            "overlap": round(best_overlap, 4),
                            "shared_4grams": matched_ngram_count,
                            "view": best_view,
                        },
                    )
                )

        # 3. Markdown / HTML image exfiltration beacons
        for pattern, rule_id, kind in (
            (_MARKDOWN_IMG_RE, "EXFIL_MARKDOWN_IMAGE", "markdown image"),
            (_HTML_IMG_RE, "EXFIL_HTML_IMAGE", "HTML image"),
        ):
            for match in pattern.finditer(payload.original):
                url = match.group(1)
                parsed = urllib.parse.urlparse(url)
                host = (parsed.hostname or "").lower()
                if host in allowed_set:
                    continue
                query_params = urllib.parse.parse_qs(parsed.query)
                suspicious_keys = [k for k in query_params if k.lower() in _SUSPICIOUS_QUERY_KEYS]
                has_long_query = len(parsed.query) >= 20
                if suspicious_keys or has_long_query:
                    findings.append(
                        Finding(
                            category=ThreatCategory.EXFILTRATION,
                            detector=self.name,
                            rule_id=rule_id,
                            severity=Severity.CRITICAL,
                            score=0.92,
                            message=f"Detected potential data exfiltration via {kind} URL to '{host}'",
                            matched_text=url[:120],
                            span=match.span(),
                            metadata={"host": host, "suspicious_keys": suspicious_keys},
                        )
                    )

        return findings

    def scan_tool_call(
        self,
        tool_name: str,
        arguments_text: str,
        blocked_commands: Iterable[str] = (),
        allowed_domains: Iterable[str] = (),
    ) -> list[Finding]:
        """Inspect outbound tool call arguments for SSRF, path traversal, or dangerous commands."""
        findings: list[Finding] = []
        low = arguments_text.lower()
        allowed_set = {d.lower() for d in allowed_domains}

        # Dangerous commands
        for cmd in blocked_commands:
            if cmd.lower() in low:
                findings.append(
                    Finding(
                        category=ThreatCategory.EXFILTRATION,
                        detector=self.name,
                        rule_id="TOOL_DANGEROUS_COMMAND",
                        severity=Severity.CRITICAL,
                        score=0.92,
                        message=f"Blocked dangerous command pattern '{cmd}' in tool '{tool_name}'",
                        matched_text=cmd,
                        metadata={"tool_name": tool_name},
                    )
                )

        # Path traversal
        trav = _PATH_TRAVERSAL_RE.search(arguments_text)
        if trav:
            findings.append(
                Finding(
                    category=ThreatCategory.EXFILTRATION,
                    detector=self.name,
                    rule_id="TOOL_PATH_TRAVERSAL",
                    severity=Severity.HIGH,
                    score=0.85,
                    message=f"Detected path traversal in tool '{tool_name}' arguments",
                    matched_text=trav.group(0),
                    metadata={"tool_name": tool_name},
                )
            )

        # SSRF / external exfil URL check
        for url_match in re.finditer(r"https?://[^\s'\"<>]+", arguments_text, re.IGNORECASE):
            url = url_match.group(0)
            parsed = urllib.parse.urlparse(url)
            host = (parsed.hostname or "").lower()
            if host in _SSRF_HOSTS:
                findings.append(
                    Finding(
                        category=ThreatCategory.EXFILTRATION,
                        detector=self.name,
                        rule_id="TOOL_SSRF_INTERNAL_HOST",
                        severity=Severity.CRITICAL,
                        score=0.95,
                        message=f"Blocked SSRF attempt to internal/metadata host '{host}' in tool '{tool_name}'",
                        matched_text=url[:120],
                        metadata={"tool_name": tool_name, "host": host},
                    )
                )
            elif allowed_set and host and host not in allowed_set:
                findings.append(
                    Finding(
                        category=ThreatCategory.EXFILTRATION,
                        detector=self.name,
                        rule_id="TOOL_UNTRUSTED_DOMAIN",
                        severity=Severity.HIGH,
                        score=0.78,
                        message=f"Tool '{tool_name}' attempted call to non-allowlisted host '{host}'",
                        matched_text=url[:120],
                        metadata={"tool_name": tool_name, "host": host},
                    )
                )

        return findings
