"""Revitalização module: measure, propose by risk, approve item by item, re-measure."""

from jareiniciou.revitalization.models import Recommendation, Snapshot
from jareiniciou.revitalization.recommendations import build_recommendations
from jareiniciou.revitalization.scoring import compute_revitalization_score

__all__ = [
    "Recommendation",
    "Snapshot",
    "build_recommendations",
    "compute_revitalization_score",
]
