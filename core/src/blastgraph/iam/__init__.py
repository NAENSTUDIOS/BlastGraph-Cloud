"""Engine 2 — Offline IAM policy evaluation, boundary/SCP precedence, and excessive-rights checks."""

from blastgraph.iam.evaluator import (
    SUPPORTED_IAM_SEMANTIC_SUBSET,
    IamEvaluation,
    IamGovernanceReport,
    analyze_iam_governance,
    evaluate_iam_access,
    evaluate_trust_policy,
)

__all__ = [
    "SUPPORTED_IAM_SEMANTIC_SUBSET",
    "IamEvaluation",
    "IamGovernanceReport",
    "analyze_iam_governance",
    "evaluate_iam_access",
    "evaluate_trust_policy",
]
