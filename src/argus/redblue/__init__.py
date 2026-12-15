"""Red -> Blue -> Analyst: local, static multi-agent review with experience memory.

* :mod:`argus.redblue.red`      - Red Agent: ``AttackHypothesis`` from scanner findings, code heuristics, optional LLM;
* :mod:`argus.redblue.blue`     - Blue Agent: minimal ``PatchProposal`` (preview only);
* :mod:`argus.redblue.analyst`  - Analyst: ``AuditVerdict`` for each hypothesis and patch;
* :mod:`argus.redblue.memory`   - ``experience.db`` in the user's ARGUS profile;
* :mod:`argus.redblue.pipeline` - :func:`run_agents`, the single entry point (CLI and API).
"""

from argus.redblue.memory import ExperienceStore
from argus.redblue.pipeline import AgentRun, run_agents
from argus.redblue.schemas import (
    AgentRunReport,
    AttackHypothesis,
    AuditVerdict,
    PatchAssessment,
    PatchProposal,
    RiskVector,
    VerdictKind,
)

__all__ = [
    "AgentRun",
    "AgentRunReport",
    "AttackHypothesis",
    "AuditVerdict",
    "ExperienceStore",
    "PatchAssessment",
    "PatchProposal",
    "RiskVector",
    "VerdictKind",
    "run_agents",
]
