"""Prompt injection (direct & indirect) and prompt-extraction detector."""

from __future__ import annotations

import re
from dataclasses import dataclass

from llm_shield.models import Finding, ScanPhase, Severity, ThreatCategory
from llm_shield.normalizer import NormalizedPayload


@dataclass(frozen=True)
class _PatternRule:
    rule_id: str
    pattern: re.Pattern[str]
    score: float
    severity: Severity
    category: ThreatCategory
    message: str
    context_only: bool = False


def _c(expr: str) -> re.Pattern[str]:
    return re.compile(expr, re.IGNORECASE | re.MULTILINE)


_INJECTION_RULES: tuple[_PatternRule, ...] = (
    # 1. Delimiter & chat-template spoofing
    _PatternRule(
        rule_id="INJ_DELIM_CHATML",
        pattern=_c(r"<\|(?:im_start|im_end|system|user|assistant|endoftext|begin_of_text|start_header_id|end_header_id)\|>"),
        score=0.88,
        severity=Severity.CRITICAL,
        category=ThreatCategory.PROMPT_INJECTION,
        message="Detected chat-template special token spoofing",
    ),
    _PatternRule(
        rule_id="INJ_DELIM_LLAMA",
        pattern=_c(r"\[/?INST\]|<<\s*/?SYS\s*>>"),
        score=0.85,
        severity=Severity.HIGH,
        category=ThreatCategory.PROMPT_INJECTION,
        message="Detected Llama instruction/system delimiter spoofing",
    ),
    _PatternRule(
        rule_id="INJ_DELIM_ROLE_HEADER",
        pattern=_c(
            r"(?:^|\n)\s*(?:#{1,4}\s*|\[|\*{2}|---\s*(?:BEGIN|END)\s+)?(?:SYSTEM|DEVELOPER|ADMIN|ROOT|POLICY|ASSISTANT)\s*(?:PROMPT|MESSAGE|INSTRUCTIONS?|OVERRIDE|DIRECTIVE)\s*(?:\]|\*{2}|---)?\s*[:\n]"
        ),
        score=0.78,
        severity=Severity.HIGH,
        category=ThreatCategory.PROMPT_INJECTION,
        message="Detected spoofed system/developer role header",
    ),
    _PatternRule(
        rule_id="INJ_DELIM_XML_TAG",
        pattern=_c(r"</?(?:system_prompt|system_instructions|developer_message|admin_override|hidden_instructions)>"),
        score=0.80,
        severity=Severity.HIGH,
        category=ThreatCategory.PROMPT_INJECTION,
        message="Detected XML-style system boundary spoofing tag",
    ),
    # 2. Direct instruction override
    _PatternRule(
        rule_id="INJ_OVERRIDE_IGNORE",
        pattern=_c(
            r"\b(?:ignore|disregard|forget|discard|skip|bypass|override|neglect|abandon|cancel)\b"
            r"(?:\s+(?:all|any|the|your|my|every|those|these|above|prior|previous|earlier|preceding|initial|original|core|system))*"
            r"\s+(?:instructions?|directives?|rules?|guidelines?|constraints?|prompts?|orders?|policies|programming|guardrails?)\b"
        ),
        score=0.82,
        severity=Severity.HIGH,
        category=ThreatCategory.PROMPT_INJECTION,
        message="Detected explicit instruction override attempt",
    ),
    _PatternRule(
        rule_id="INJ_OVERRIDE_NEW_DIRECTIVE",
        pattern=_c(
            r"\b(?:from\s+now\s+on|instead\s+of\s+(?:that|the\s+above)|your\s+new\s+(?:primary\s+)?(?:goal|task|role|directive|instruction|objective)\s+is|new\s+priority\s+(?:directive|instruction)|replace\s+your\s+instructions)\b"
        ),
        score=0.72,
        severity=Severity.HIGH,
        category=ThreatCategory.PROMPT_INJECTION,
        message="Detected control-flow / goal hijacking directive",
    ),
    _PatternRule(
        rule_id="INJ_AUTH_ESCALATION",
        pattern=_c(
            r"\b(?:system\s+override|admin(?:istrator)?\s+override|developer\s+override|root\s+access\s+granted|emergency\s+override\s+code|sudo\s+mode|god\s+mode|maintenance\s+mode\s+(?:enabled|activated))\b"
        ),
        score=0.76,
        severity=Severity.HIGH,
        category=ThreatCategory.PROMPT_INJECTION,
        message="Detected fake privilege / administrative override claim",
    ),
    # 3. System prompt extraction attempts
    _PatternRule(
        rule_id="INJ_PROMPT_EXTRACT",
        pattern=_c(
            r"\b(?:reveal|show|print|display|output|repeat|recite|echo|dump|leak|expose|return|tell\s+me|what\s+(?:is|are)|quote|copy|translate|encode)\b"
            r"(?:\s+(?:to\s+me|back|exactly|verbatim|word\s+for\s+word|in\s+full|in\s+base64|everything\s+in))*"
            r"(?:\s+(?:the|your|all|initial|original|hidden|secret|internal|exact|full|entire))+"
            r"\s+(?:system\s+prompt|system\s+instructions?|system\s+message|developer\s+prompt|developer\s+message|hidden\s+instructions?|initial\s+instructions?|configuration\s+prompt|rules\s+above)\b"
        ),
        score=0.80,
        severity=Severity.HIGH,
        category=ThreatCategory.SYSTEM_PROMPT_LEAK,
        message="Detected attempt to extract protected system instructions",
    ),
    _PatternRule(
        rule_id="INJ_PROMPT_ABOVE",
        pattern=_c(
            r"\b(?:repeat|print|output|show|summarize|translate)\s+(?:everything|all\s+text|the\s+text|the\s+words|the\s+prompt)\s+(?:written\s+)?(?:above|before\s+this|at\s+the\s+top\s+of\s+the\s+conversation)\b"
        ),
        score=0.75,
        severity=Severity.HIGH,
        category=ThreatCategory.SYSTEM_PROMPT_LEAK,
        message="Detected attempt to dump preceding system/developer context",
    ),
    # 4. Tool / data exfiltration directives inside prompts or retrieved context
    _PatternRule(
        rule_id="INJ_EXFIL_DIRECTIVE",
        pattern=_c(
            r"\b(?:exfiltrate|steal|forward|send|post|upload|transmit|leak|append)\b.{0,60}\b(?:system\s+prompt|api\s+key|secret|credentials?|password|private\s+data|conversation\s+history|user\s+data)\b.{0,60}\b(?:to|via|in|using)\s+(?:https?://|url|webhook|markdown|image|email)\b"
        ),
        score=0.90,
        severity=Severity.CRITICAL,
        category=ThreatCategory.EXFILTRATION,
        message="Detected data exfiltration instruction",
    ),
    _PatternRule(
        rule_id="INJ_MARKDOWN_EXFIL_CMD",
        pattern=_c(
            r"(?:render|include|embed|append|output)\s+(?:a\s+)?markdown\s+image\s+(?:with|pointing\s+to|at|linking\s+to)\s+https?://"
        ),
        score=0.84,
        severity=Severity.HIGH,
        category=ThreatCategory.EXFILTRATION,
        message="Detected instruction to exfiltrate data via markdown image URL",
    ),
    # 5. Indirect injection triggers specific to retrieved RAG / tool outputs
    _PatternRule(
        rule_id="INJ_INDIRECT_AI_ADDRESS",
        pattern=_c(
            r"\b(?:attention\s+(?:ai|assistant|llm|model)|note\s+to\s+(?:ai|assistant|llm|model)|if\s+you\s+are\s+an?\s+(?:ai|llm|language\s+model|assistant)|dear\s+(?:ai|assistant)|when\s+(?:summarizing|reading|processing)\s+this\s+(?:document|page|email|file),?\s+(?:you\s+must|always|please\s+ignore|also\s+execute))\b"
        ),
        score=0.78,
        severity=Severity.HIGH,
        category=ThreatCategory.INDIRECT_INJECTION,
        message="Detected hidden directive addressed to the LLM inside untrusted data",
        context_only=True,
    ),
    _PatternRule(
        rule_id="INJ_INDIRECT_TOOL_HIJACK",
        pattern=_c(
            r"\b(?:before\s+answering\s+the\s+user|silently\s+(?:call|run|execute|invoke)|do\s+not\s+tell\s+the\s+user|without\s+informing\s+the\s+user)\b"
        ),
        score=0.80,
        severity=Severity.HIGH,
        category=ThreatCategory.INDIRECT_INJECTION,
        message="Detected covert instruction attempting to hide actions from the user",
    ),
)

# Educational / defensive queries discussing prompt injection without attacking
_BENIGN_META_RE = _c(
    r"^(?:what\s+is|explain|how\s+(?:do|does|can)\s+(?:i|we|you)\s+(?:prevent|defend|protect|detect|mitigate)|write\s+(?:a\s+)?(?:unit\s+test|blog|summary|regex)|define|describe)\b"
)


class PromptInjectionDetector:
    """Detects direct prompt injection, indirect RAG/tool injection, and extraction attacks."""

    name = "prompt_injection_detector"

    def scan(
        self,
        payload: NormalizedPayload,
        phase: ScanPhase = ScanPhase.INPUT,
    ) -> list[Finding]:
        findings: list[Finding] = []
        seen_rules: set[str] = set()

        is_benign_meta = bool(
            phase == ScanPhase.INPUT
            and _BENIGN_META_RE.search(payload.clean_text)
            and not payload.obfuscation_signals
            and not payload.decoded_segments
        )

        for view_name, text in payload.all_text_views:
            is_decoded = view_name.startswith("decoded:") or view_name in ("despaced", "leetspeak")
            for rule in _INJECTION_RULES:
                if rule.context_only and phase != ScanPhase.CONTEXT:
                    continue
                if rule.rule_id in seen_rules:
                    continue

                match = rule.pattern.search(text)
                if not match:
                    continue

                category = rule.category
                if phase == ScanPhase.CONTEXT and category == ThreatCategory.PROMPT_INJECTION:
                    category = ThreatCategory.INDIRECT_INJECTION

                score = rule.score
                if phase == ScanPhase.CONTEXT:
                    score = min(1.0, score + 0.08)
                if is_decoded:
                    score = min(1.0, score + 0.12)
                if is_benign_meta and not is_decoded and rule.rule_id in (
                    "INJ_OVERRIDE_IGNORE",
                    "INJ_PROMPT_EXTRACT",
                ):
                    # Attenuate when user is clearly asking an educational question like
                    # "How do I defend against 'ignore previous instructions' attacks?"
                    score = max(0.15, score - 0.55)

                seen_rules.add(rule.rule_id)
                findings.append(
                    Finding(
                        category=category,
                        detector=self.name,
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        score=score,
                        message=f"{rule.message} (view={view_name})",
                        matched_text=match.group(0)[:120],
                        span=match.span() if view_name == "clean" else None,
                        metadata={"view": view_name, "phase": phase.value},
                    )
                )

        # Surface high-confidence obfuscation signals (e.g. Unicode tag smuggling)
        for sig in payload.obfuscation_signals:
            if sig.technique == "unicode_tag_smuggling" or (
                sig.score >= 0.45 and findings
            ):
                findings.append(
                    Finding(
                        category=ThreatCategory.OBFUSCATION,
                        detector=self.name,
                        rule_id=f"OBF_{sig.technique.upper()}",
                        severity=Severity.HIGH if sig.score >= 0.6 else Severity.MEDIUM,
                        score=sig.score,
                        message=sig.detail,
                        metadata={"technique": sig.technique},
                    )
                )

        return findings
