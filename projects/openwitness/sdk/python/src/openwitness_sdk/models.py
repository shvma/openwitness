"""Typed admission results, policy subjects, and checkpoint receipts."""

from dataclasses import dataclass
from enum import Enum
import re
from typing import Mapping, Optional, Tuple

_SHA256 = re.compile(r"[0-9a-f]{64}")


def is_sha256(value: object) -> bool:
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


class DecisionStatus(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REVIEW = "review"


class CheckStatus(str, Enum):
    CONSISTENT = "consistent"
    DRIFT = "drift"
    UNCHECKABLE = "uncheckable"


@dataclass(frozen=True)
class Subject:
    name: str
    sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("subject name must be a nonempty string")
        if not is_sha256(self.sha256):
            raise ValueError("subject SHA-256 must be 64 lowercase hexadecimal characters")


@dataclass(frozen=True)
class Reason:
    code: str
    check_id: Optional[str]


@dataclass(frozen=True)
class CheckpointReceipt:
    run_id: str
    artifact_sha256: str
    checkpoint_sha256: str
    head_sha256: str
    policy_sha256: str
    entry_count: int


@dataclass(frozen=True)
class Check:
    id: str
    status: CheckStatus


@dataclass(frozen=True)
class Decision:
    status: DecisionStatus
    subject: Subject
    catalog_sha256: str
    contract_sha256: str
    issuer: Optional[str]
    reasons: Tuple[Reason, ...]
    checks: Tuple[Check, ...]

    @property
    def allowed(self) -> bool:
        return self.status is DecisionStatus.ALLOW

    def __bool__(self) -> bool:
        return self.allowed


@dataclass(frozen=True)
class SuiteCoverage:
    required: int
    supplied: int
    allowed: int
    denied: int
    review: int
    missing: int


@dataclass(frozen=True)
class SuiteDecision:
    status: DecisionStatus
    subject: Subject
    catalog_sha256: str
    suite_sha256: str
    scenarios: Mapping[str, Decision]
    coverage: SuiteCoverage

    @property
    def allowed(self) -> bool:
        return self.status is DecisionStatus.ALLOW

    def __bool__(self) -> bool:
        return self.allowed
