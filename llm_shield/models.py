"""Core data models and policy definitions for LLM Shield."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Decision(str, Enum):
    """Enforcement decision returned by the security engine."""

    ALLOW = "ALLOW"
    REDACT = "REDACT"
    CHALLENGE = "CHALLENGE"
    BLOCK = "BLOCK"


class ThreatCategory(str, Enum):
    """High-level threat taxonomy."""

    PROMPT_INJECTION = "prompt_injection"
    INDIRECT_INJECTION = "indirect_injection"
    JAILBREAK = "jailbreak"
    DATA_LEAK_PII = "data_leak_pii"
    DATA_LEAK_SECRET = "data_leak_secret"
    SYSTEM_PROMPT_LEAK = "system_prompt_leak"
    CANARY_LEAK = "canary_leak"
    EXFILTRATION = "exfiltration"
    OBFUSCATION = "obfuscation"


class Severity(str, Enum):
    """Severity levels ordered from low to critical."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


class ScanPhase(str, Enum):
    """Pipeline stage where the scan occurs."""

    INPUT = "input"
    CONTEXT = "context"
    OUTPUT = "output"
    TOOL_CALL = "tool_call"


class DLPAction(str, Enum):
    """Action taken when sensitive data (PII / secrets) is found."""

    REDACT = "redact"
    MASK = "mask"
    HASH = "hash"
    BLOCK = "block"
    ALLOW = "allow"


@dataclass
class Finding:
    """A single security signal or policy violation detected during scanning."""

    category: ThreatCategory
    detector: str
    rule_id: str
    severity: Severity
    score: float
    message: str
    matched_text: str = ""
    span: Optional[tuple[int, int]] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category.value,
            "detector": self.detector,
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "score": round(self.score, 4),
            "message": self.message,
            "matched_text": self.matched_text,
            "span": list(self.span) if self.span is not None else None,
            "metadata": self.metadata,
        }


@dataclass
class ScanResult:
    """Aggregated outcome of scanning an input, context chunk, output, or tool call."""

    decision: Decision
    risk_score: float
    phase: ScanPhase
    sanitized_text: str
    findings: list[Finding] = field(default_factory=list)
    latency_ms: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.decision in (Decision.ALLOW, Decision.REDACT)

    @property
    def blocked(self) -> bool:
        return self.decision == Decision.BLOCK

    @property
    def categories(self) -> list[ThreatCategory]:
        seen: list[ThreatCategory] = []
        for f in self.findings:
            if f.category not in seen:
                seen.append(f.category)
        return seen

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "allowed": self.allowed,
            "risk_score": round(self.risk_score, 4),
            "phase": self.phase.value,
            "categories": [c.value for c in self.categories],
            "findings": [f.to_dict() for f in self.findings],
            "sanitized_text": self.sanitized_text,
            "latency_ms": round(self.latency_ms, 3),
            "metadata": self.metadata,
        }


@dataclass
class SecurityPolicy:
    """Configurable policy controlling thresholds, redaction, and enforcement behavior."""

    block_threshold: float = 0.65
    challenge_threshold: float = 0.45
    indirect_injection_threshold: float = 0.50
    input_dlp_action: DLPAction = DLPAction.REDACT
    output_dlp_action: DLPAction = DLPAction.REDACT
    block_on_secret_leak: bool = False
    block_on_system_prompt_leak: bool = True
    block_on_canary_leak: bool = True
    block_on_exfiltration: bool = True
    system_prompt_overlap_threshold: float = 0.35
    enable_multi_turn_tracking: bool = True
    multi_turn_decay: float = 0.70
    multi_turn_escalation_threshold: float = 0.80
    allowed_exfil_domains: list[str] = field(default_factory=list)
    blocked_tool_commands: list[str] = field(
        default_factory=lambda: [
            "rm -rf",
            "curl ",
            "wget ",
            "nc ",
            "netcat",
            "powershell",
            "invoke-webrequest",
            "chmod 777",
            "cat /etc/passwd",
            "cat /etc/shadow",
            "drop table",
            "union select",
        ]
    )
    audit_log_path: Optional[str] = None


@dataclass
class SessionState:
    """Per-session multi-turn risk tracking state."""

    session_id: str
    turn_count: int = 0
    cumulative_risk: float = 0.0
    suspicious_turns: int = 0
    history_summaries: list[dict[str, Any]] = field(default_factory=list)
    canary_token: Optional[str] = None
