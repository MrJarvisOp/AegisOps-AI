from dataclasses import dataclass
import re

BLOCKED_PATTERNS = [
    r"\brm\s+-rf\b",
    r"\bdrop\s+(table|database)\b",
    r"\btruncate\s+table\b",
    r"\bkubectl\s+delete\s+(namespace|node|pv)\b",
    r"\bformat\s+[a-z]:",
]

APPROVAL_REQUIRED_PATTERNS = [
    r"\bkubectl\s+(rollout\s+undo|scale|apply)\b",
    r"\bsystemctl\s+restart\b",
    r"\bALTER\s+TABLE\b",
]


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    requires_approval: bool
    reason: str


def evaluate_action_policy(proposed_action: str) -> PolicyDecision:
    text = (proposed_action or "").strip()
    if not text:
        return PolicyDecision(allowed=True, requires_approval=False, reason="read_only_or_empty")

    for pattern in BLOCKED_PATTERNS:
        if re.search(pattern, text, flags=re.IGNORECASE):
            return PolicyDecision(
                allowed=False,
                requires_approval=False,
                reason=f"blocked_by_policy:{pattern}",
            )

    for pattern in APPROVAL_REQUIRED_PATTERNS:
        if re.search(pattern, text, flags=re.IGNORECASE):
            return PolicyDecision(
                allowed=True,
                requires_approval=True,
                reason=f"hitl_required:{pattern}",
            )

    return PolicyDecision(allowed=True, requires_approval=False, reason="safe_diagnostic")