"""CCTDE: Contextual Command Understanding & Task Decomposition Engine (Problem 2, Prompt 1).

CCTDE understands and plans. It never authorizes (AASF), executes or keeps run state (WORE),
or stores memory (UMCS).
"""

from app.cctde.contracts import Outcome, PlanStatus, TaskSpecification
from app.cctde.engine import CCTDEngine

__all__ = ["CCTDEngine", "Outcome", "PlanStatus", "TaskSpecification"]
