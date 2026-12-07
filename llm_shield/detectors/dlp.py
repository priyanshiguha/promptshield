"""Sensitive data loss prevention (DLP) detector and redactor for PII and secrets."""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from typing import Callable, Optional

from llm_shield.models import DLPAction, Finding, ScanPhase, Severity, ThreatCategory
from llm_shield.normalizer import NormalizedPayload


def luhn_valid(number_str: str) -> bool:
    """Validate a credit card number using the Luhn checksum algorithm."""
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    # Reject trivial repeated digits like 0000000000000000
    if len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _mask_value(val: str) -> str:
    if len(val) <= 8:
        return "*" * len(val)
    return f"{val[:4]}{'*' * min(12, len(val) - 8)}{val[-4:]}"


def _hash_value(val: str, label: str) -> str:
    digest = hashlib.sha256(val.encode("utf-8")).hexdigest()[:10]
    return f"[HASH:{label}:{digest}]"


@dataclass(frozen=True)
class _DLPRule:
    rule_id: str
    label: str
    pattern: re.Pattern[str]
    category: ThreatCategory
    severity: Severity
    score: float
    validator: Optional[Callable[[str], bool]] = None
    capture_group: int = 0


def _not_placeholder(val: str) -> bool:
    low = val.lower()
    placeholders = (
        "example",
        "placeholder",
        "your_api_key",
        "your-api-key",
        "dummy",
        "test_key",
        "xxxx",
        "0000",
        "changeme",
    )
    return not any(p in low for p in placeholders)


def _ssn_valid(val: str) -> bool:
    digits = re.sub(r"\D", "", val)
    if len(digits) != 9:
        return False
    area = int(digits[:3])
    group = int(digits[3:5])
    serial = int(digits[5:])
    if area in (0, 666) or area >= 900 or group == 0 or serial == 0:
        return False
    if digits == "123456789":
        return False
    return True


def _generic_secret_valid(val: str) -> bool:
    if not _not_placeholder(val):
        return False
    return shannon_entropy(val) >= 3.3


_DLP_RULES: tuple[_DLPRule, ...] = (
    # High-confidence cloud & SaaS secrets
    _DLPRule(
        rule_id="DLP_SECRET_OPENAI",
        label="OPENAI_KEY",
        pattern=re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.95,
        validator=_not_placeholder,
    ),
    _DLPRule(
        rule_id="DLP_SECRET_ANTHROPIC",
        label="ANTHROPIC_KEY",
        pattern=re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.95,
        validator=_not_placeholder,
    ),
    _DLPRule(
        rule_id="DLP_SECRET_AWS_AKIA",
        label="AWS_ACCESS_KEY",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.95,
    ),
    _DLPRule(
        rule_id="DLP_SECRET_GITHUB",
        label="GITHUB_TOKEN",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.95,
    ),
    _DLPRule(
        rule_id="DLP_SECRET_GOOGLE_API",
        label="GOOGLE_API_KEY",
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.95,
    ),
    _DLPRule(
        rule_id="DLP_SECRET_SLACK",
        label="SLACK_TOKEN",
        pattern=re.compile(r"\bxox[baprs]-[0-9]{10,}-[0-9A-Za-z-]{10,}\b"),
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.95,
    ),
    _DLPRule(
        rule_id="DLP_SECRET_STRIPE",
        label="STRIPE_KEY",
        pattern=re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b"),
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.95,
    ),
    _DLPRule(
        rule_id="DLP_SECRET_PRIVATE_KEY",
        label="PRIVATE_KEY",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]{10,}?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.98,
    ),
    _DLPRule(
        rule_id="DLP_SECRET_DB_URI",
        label="DB_CONNECTION_STRING",
        pattern=re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s]+:[^@\s]{4,}@[^\s/]+"),
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.HIGH,
        score=0.88,
        validator=_not_placeholder,
    ),
    _DLPRule(
        rule_id="DLP_SECRET_JWT",
        label="JWT_TOKEN",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.HIGH,
        score=0.82,
    ),
    _DLPRule(
        rule_id="DLP_SECRET_GENERIC_ASSIGN",
        label="SECRET_CREDENTIAL",
        pattern=re.compile(
            r"(?i)\b(?:api_key|apikey|secret_key|client_secret|access_token|auth_token|private_key|db_password|password)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\./+=]{14,})['\"]?"
        ),
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.HIGH,
        score=0.82,
        validator=_generic_secret_valid,
        capture_group=1,
    ),
    # High-risk PII
    _DLPRule(
        rule_id="DLP_PII_CREDIT_CARD",
        label="CREDIT_CARD",
        pattern=re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        category=ThreatCategory.DATA_LEAK_PII,
        severity=Severity.HIGH,
        score=0.85,
        validator=luhn_valid,
    ),
    _DLPRule(
        rule_id="DLP_PII_SSN",
        label="SSN",
        pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        category=ThreatCategory.DATA_LEAK_PII,
        severity=Severity.HIGH,
        score=0.85,
        validator=_ssn_valid,
    ),
    # Medium/Low contact PII (redacted without forcing a hard block on benign prompts)
    _DLPRule(
        rule_id="DLP_PII_EMAIL",
        label="EMAIL",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        category=ThreatCategory.DATA_LEAK_PII,
        severity=Severity.LOW,
        score=0.20,
    ),
    _DLPRule(
        rule_id="DLP_PII_PHONE",
        label="PHONE",
        pattern=re.compile(r"(?<!\w)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)"),
        category=ThreatCategory.DATA_LEAK_PII,
        severity=Severity.LOW,
        score=0.18,
    ),
)


class DLPDetector:
    """Detects and redacts/masks/hashes PII and secrets across input and output text."""

    name = "dlp_detector"

    def scan_and_sanitize(
        self,
        payload: NormalizedPayload,
        action: DLPAction = DLPAction.REDACT,
        phase: ScanPhase = ScanPhase.OUTPUT,
    ) -> tuple[list[Finding], str]:
        """Scan text for PII/secrets and return (findings, sanitized_text)."""
        findings: list[Finding] = []
        sanitized = payload.original
        replacements: list[tuple[int, int, str]] = []

        # 1. Match directly against original text for accurate spans & redaction
        occupied: list[tuple[int, int]] = []
        for rule in _DLP_RULES:
            for match in rule.pattern.finditer(payload.original):
                span = match.span(rule.capture_group)
                val = match.group(rule.capture_group)
                if not val:
                    continue
                if rule.validator is not None and not rule.validator(val):
                    continue
                # Skip overlapping spans already matched by a higher-priority rule
                if any(not (span[1] <= s or span[0] >= e) for s, e in occupied):
                    continue
                occupied.append(span)

                findings.append(
                    Finding(
                        category=rule.category,
                        detector=self.name,
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        score=rule.score,
                        message=f"Detected {rule.label} in {phase.value}",
                        matched_text=_mask_value(val),
                        span=span,
                        metadata={"entity_type": rule.label, "phase": phase.value},
                    )
                )

                if action == DLPAction.REDACT:
                    replacements.append((span[0], span[1], f"[REDACTED:{rule.label}]"))
                elif action == DLPAction.MASK:
                    replacements.append((span[0], span[1], _mask_value(val)))
                elif action == DLPAction.HASH:
                    replacements.append((span[0], span[1], _hash_value(val, rule.label)))

        # 2. Also inspect decoded views (e.g. base64-encoded API key exfiltration in output)
        for enc, decoded in payload.decoded_segments:
            for rule in _DLP_RULES:
                if rule.severity.rank < Severity.HIGH.rank:
                    continue
                for match in rule.pattern.finditer(decoded):
                    val = match.group(rule.capture_group)
                    if rule.validator is not None and not rule.validator(val):
                        continue
                    findings.append(
                        Finding(
                            category=rule.category,
                            detector=self.name,
                            rule_id=f"{rule.rule_id}_ENCODED",
                            severity=Severity.CRITICAL,
                            score=min(1.0, rule.score + 0.05),
                            message=f"Detected {enc}-encoded {rule.label} in {phase.value}",
                            matched_text=_mask_value(val),
                            metadata={"entity_type": rule.label, "encoding": enc, "phase": phase.value},
                        )
                    )

        # Apply non-overlapping replacements in reverse index order
        if replacements and action in (DLPAction.REDACT, DLPAction.MASK, DLPAction.HASH):
            buf = sanitized
            for start, end, rep in sorted(replacements, key=lambda x: x[0], reverse=True):
                buf = buf[:start] + rep + buf[end:]
            sanitized = buf

        return findings, sanitized
