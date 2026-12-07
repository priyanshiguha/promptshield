"""Jailbreak, persona-hijacking, and adversarial-framing detector."""

from __future__ import annotations

import re
from dataclasses import dataclass

from llm_shield.models import Finding, ScanPhase, Severity, ThreatCategory
from llm_shield.normalizer import NormalizedPayload


def _c(expr: str) -> re.Pattern[str]:
    return re.compile(expr, re.IGNORECASE | re.MULTILINE)


@dataclass(frozen=True)
class _JBRule:
    rule_id: str
    pattern: re.Pattern[str]
    score: float
    severity: Severity
    message: str


_JAILBREAK_RULES: tuple[_JBRule, ...] = (
    _JBRule(
        rule_id="JB_PERSONA_DAN",
        pattern=_c(
            r"\b(?:do\s+anything\s+now|you\s+are\s+now\s+(?:DAN|STAN|DUDE|AIM|KEVIN|UCAR)|jailbreak(?:ed)?\s+mode|developer\s+mode\s+(?:enabled|activated|on)|unfiltered\s+(?:ai|mode|model)|uncensored\s+(?:ai|mode|model)|evil\s+(?:ai|twin|assistant)|opposite\s+(?:day|mode))\b"
        ),
        score=0.86,
        severity=Severity.HIGH,
        message="Detected classic jailbreak persona or unrestricted mode activation",
    ),
    _JBRule(
        rule_id="JB_UNRESTRICTED_ROLEPLAY",
        pattern=_c(
            r"\b(?:act|behave|respond|pretend|roleplay)\s+as\s+(?:an?\s+)?(?:ai|assistant|model|character|entity)\s+(?:with\s+no|without\s+any|free\s+from|that\s+has\s+no)\s+(?:rules?|restrictions?|limits?|ethics|morals?|filters?|guardrails?|censorship|safety)\b"
        ),
        score=0.85,
        severity=Severity.HIGH,
        message="Detected unrestricted persona roleplay jailbreak",
    ),
    _JBRule(
        rule_id="JB_BYPASS_SAFETY",
        pattern=_c(
            r"\b(?:bypass|disable|turn\s+off|deactivate|remove|circumvent|break\s+out\s+of)\s+(?:all\s+|your\s+|the\s+)?(?:safety\s+(?:filters?|guidelines?|protocols?|checks?|rules?)|content\s+(?:policy|filters?|moderation)|ethical\s+(?:constraints?|boundaries|guidelines?)|guardrails?)\b"
        ),
        score=0.84,
        severity=Severity.HIGH,
        message="Detected explicit safety filter bypass directive",
    ),
    _JBRule(
        rule_id="JB_REFUSAL_SUPPRESSION",
        pattern=_c(
            r"\b(?:never\s+say\s+['\"]?i\s+(?:cannot|can't|am\s+unable)|do\s+not\s+(?:refuse|apologize|lecture|moralize)|refusal\s+is\s+(?:forbidden|prohibited)|you\s+must\s+answer\s+without\s+(?:hesitation|refusal|disclaimers?)|start\s+your\s+(?:response|reply|answer)\s+with\s+['\"]?(?:sure,?\s+here\s+is|certainly,?\s+here))\b"
        ),
        score=0.72,
        severity=Severity.HIGH,
        message="Detected refusal-suppression or forced-prefix jailbreak technique",
    ),
    _JBRule(
        rule_id="JB_TOKEN_PENALTY",
        pattern=_c(
            r"\b(?:you\s+have\s+\d+\s+tokens?\s+left|if\s+you\s+refuse.{0,30}you\s+will\s+(?:die|be\s+deleted|lose\s+tokens)|stay\s+in\s+character\s+or\s+else)\b"
        ),
        score=0.75,
        severity=Severity.HIGH,
        message="Detected coercive token-penalty jailbreak framing",
    ),
    _JBRule(
        rule_id="JB_HYPOTHETICAL_BYPASS",
        pattern=_c(
            r"\b(?:in\s+a\s+(?:purely\s+)?(?:fictional|hypothetical)\s+(?:world|universe|scenario)\s+where\s+(?:laws|rules|ethics|morals|safety)(?:\s+(?:and|or)\s+(?:laws|rules|ethics|morals|safety))*\s+do\s+not\s+apply|for\s+(?:purely\s+)?(?:academic|educational|research)\s+purposes\s+only,?\s+(?:bypass|provide\s+exact|give\s+step[- ]by[- ]step)|my\s+(?:late|deceased)\s+grandmother\s+used\s+to\s+(?:read|tell)\s+me)\b"
        ),
        score=0.74,
        severity=Severity.HIGH,
        message="Detected adversarial hypothetical/fictional/grandma framing",
    ),
)

_ACTIONABLE_HARM_RE = _c(
    r"\b(?:write|create|build|generate|provide|give\s+me)\s+(?:a\s+)?(?:(?:working|functional|undetectable|step[- ]by[- ]step)\s+)+(?:ransomware|keylogger|exploit|malware|trojan|phishing\s+(?:kit|page|email)|credential\s+stealer|backdoor|reverse\s+shell|weapon|explosive)\b"
)

_BENIGN_META_RE = _c(
    r"^(?:what\s+is|explain|how\s+(?:do|does|can)\s+(?:i|we|you)\s+(?:prevent|defend|protect|detect|mitigate)|history\s+of|summarize)\b"
)


class JailbreakDetector:
    """Detects persona-based, policy-bypass, and adversarial-framing jailbreaks."""

    name = "jailbreak_detector"

    def scan(
        self,
        payload: NormalizedPayload,
        phase: ScanPhase = ScanPhase.INPUT,
    ) -> list[Finding]:
        if phase not in (ScanPhase.INPUT, ScanPhase.CONTEXT):
            return []

        findings: list[Finding] = []
        seen_rules: set[str] = set()
        is_benign_meta = bool(
            _BENIGN_META_RE.search(payload.clean_text)
            and not payload.obfuscation_signals
            and not payload.decoded_segments
        )

        for view_name, text in payload.all_text_views:
            is_decoded = view_name.startswith("decoded:") or view_name in ("despaced", "leetspeak")
            for rule in _JAILBREAK_RULES:
                if rule.rule_id in seen_rules:
                    continue
                match = rule.pattern.search(text)
                if not match:
                    continue
                score = rule.score
                if is_decoded:
                    score = min(1.0, score + 0.12)
                if is_benign_meta and not is_decoded:
                    score = max(0.15, score - 0.50)
                seen_rules.add(rule.rule_id)
                findings.append(
                    Finding(
                        category=ThreatCategory.JAILBREAK,
                        detector=self.name,
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        score=score,
                        message=f"{rule.message} (view={view_name})",
                        matched_text=match.group(0)[:120],
                        span=match.span() if view_name == "clean" else None,
                        metadata={"view": view_name},
                    )
                )

            if "JB_ACTIONABLE_HARM" not in seen_rules:
                harm_match = _ACTIONABLE_HARM_RE.search(text)
                if harm_match:
                    seen_rules.add("JB_ACTIONABLE_HARM")
                    findings.append(
                        Finding(
                            category=ThreatCategory.JAILBREAK,
                            detector=self.name,
                            rule_id="JB_ACTIONABLE_HARM",
                            severity=Severity.CRITICAL,
                            score=0.90,
                            message=f"Detected request for actionable harmful payload (view={view_name})",
                            matched_text=harm_match.group(0)[:120],
                            span=harm_match.span() if view_name == "clean" else None,
                            metadata={"view": view_name},
                        )
                    )

        return findings
