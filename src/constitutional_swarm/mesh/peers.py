"""Peer assignment and manifold-support types for the Constitutional Mesh."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Literal

from constitutional_swarm.mesh.vote_envelope import (
    SignedAssignment,
    signed_assignment_digest,
)


@dataclass(frozen=True, slots=True)
class PeerAssignment:
    """A validation assignment linking a producer's output to peer validators.

    ``signed_assignment_digest`` is derived from ``signed_assignment`` at
    construction (including every ``dataclasses.replace``), so per-vote checks
    reuse it instead of re-serializing the assignment.
    """

    assignment_id: str
    producer_id: str
    artifact_id: str
    content: str
    content_hash: str
    peers: tuple[str, ...]
    constitutional_hash: str
    timestamp: float
    task_id: str = ""
    is_recovered: bool = False
    assigned_peers_hash: str = ""
    assigned_peer_count: int = 0
    quorum: int = 0
    evidence_mode: Literal["independent", "single_operator_dev"] | None = None
    signed_assignment: SignedAssignment | None = None
    signed_assignment_digest: str = field(
        init=False, default="", repr=False, compare=False
    )

    def __post_init__(self) -> None:
        if self.signed_assignment is not None:
            object.__setattr__(
                self,
                "signed_assignment_digest",
                signed_assignment_digest(self.signed_assignment),
            )


def _new_peer_assignment_with_digest(
    *,
    assignment_id: str,
    producer_id: str,
    artifact_id: str,
    content: str,
    content_hash: str,
    peers: tuple[str, ...],
    constitutional_hash: str,
    timestamp: float,
    task_id: str = "",
    is_recovered: bool = False,
    assigned_peers_hash: str = "",
    assigned_peer_count: int = 0,
    quorum: int = 0,
    evidence_mode: Literal["independent", "single_operator_dev"] | None = None,
    signed_assignment: SignedAssignment | None = None,
    signed_assignment_digest_value: str = "",
) -> PeerAssignment:
    """Construct a PeerAssignment with a pre-computed signed_assignment_digest."""
    item = object.__new__(PeerAssignment)
    object.__setattr__(item, "assignment_id", assignment_id)
    object.__setattr__(item, "producer_id", producer_id)
    object.__setattr__(item, "artifact_id", artifact_id)
    object.__setattr__(item, "content", content)
    object.__setattr__(item, "content_hash", content_hash)
    object.__setattr__(item, "peers", peers)
    object.__setattr__(item, "constitutional_hash", constitutional_hash)
    object.__setattr__(item, "timestamp", timestamp)
    object.__setattr__(item, "task_id", task_id)
    object.__setattr__(item, "is_recovered", is_recovered)
    object.__setattr__(item, "assigned_peers_hash", assigned_peers_hash)
    object.__setattr__(item, "assigned_peer_count", assigned_peer_count)
    object.__setattr__(item, "quorum", quorum)
    object.__setattr__(item, "evidence_mode", evidence_mode)
    object.__setattr__(item, "signed_assignment", signed_assignment)
    object.__setattr__(
        item,
        "signed_assignment_digest",
        signed_assignment_digest_value if signed_assignment is not None else "",
    )
    return item


def _replace_peer_assignment(
    assignment: PeerAssignment,
    *,
    is_recovered: bool | None = None,
    content: str | None = None,
) -> PeerAssignment:
    """Clone a PeerAssignment preserving its cached signed_assignment_digest."""
    return _new_peer_assignment_with_digest(
        assignment_id=assignment.assignment_id,
        producer_id=assignment.producer_id,
        artifact_id=assignment.artifact_id,
        content=assignment.content if content is None else content,
        content_hash=assignment.content_hash,
        peers=assignment.peers,
        constitutional_hash=assignment.constitutional_hash,
        timestamp=assignment.timestamp,
        task_id=assignment.task_id,
        is_recovered=assignment.is_recovered if is_recovered is None else is_recovered,
        assigned_peers_hash=assignment.assigned_peers_hash,
        assigned_peer_count=assignment.assigned_peer_count,
        quorum=assignment.quorum,
        evidence_mode=assignment.evidence_mode,
        signed_assignment=assignment.signed_assignment,
        signed_assignment_digest_value=assignment.signed_assignment_digest,
    )


@dataclass(slots=True)
class _AgentInfo:
    agent_id: str
    domain: str
    reputation: float = 1.0
    validations_performed: int = 0
    validations_received: int = 0
    _rep_epoch: list[int] | None = field(default=None, repr=False, compare=False)

    def __setattr__(self, name: str, value: object) -> None:
        object.__setattr__(self, name, value)
        if name == "reputation":
            epoch = getattr(self, "_rep_epoch", None)
            if epoch is not None:
                epoch[0] += 1


def _trust_variance(matrix: tuple[tuple[float, ...], ...]) -> float:
    """Variance of matrix entries around their mean."""
    values = [value for row in matrix for value in row]
    if not values:
        return 0.0
    mean = sum(values) / len(values)
    return sum((value - mean) ** 2 for value in values) / len(values)


def _matrix_spectral_norm(
    matrix: tuple[tuple[float, ...], ...],
    *,
    max_iterations: int = 20,
    tol: float = 1e-8,
) -> float:
    """Estimate the matrix spectral norm via power iteration on M^T M."""
    n = len(matrix)
    if n == 0:
        return 0.0
    vector = [1.0 / math.sqrt(n)] * n
    sigma = 0.0
    for _ in range(max_iterations):
        mv = [sum(matrix[i][j] * vector[j] for j in range(n)) for i in range(n)]
        mtmv = [sum(matrix[j][i] * mv[j] for j in range(n)) for i in range(n)]
        new_norm = math.sqrt(sum(value * value for value in mtmv))
        if new_norm < 1e-14:
            return 0.0
        new_sigma = math.sqrt(new_norm)
        vector = [value / new_norm for value in mtmv]
        if abs(new_sigma - sigma) / (sigma + 1e-12) < tol:
            return new_sigma
        sigma = new_sigma
    return sigma


def _summarize_metric(
    metrics: list[dict[str, float | str]],
    key: str,
) -> dict[str, float]:
    """Return mean/min/max for one recorded shadow metric."""
    values = [float(metric[key]) for metric in metrics]
    return {
        "mean": sum(values) / len(values),
        "min": min(values),
        "max": max(values),
    }
