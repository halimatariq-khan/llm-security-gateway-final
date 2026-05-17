"""
Metrics Tracker
----------------
In-memory store for per-request latency and evaluation stats.
Exposes helpers for generating evaluation tables.
"""

import time
from collections import defaultdict
from typing import List, Dict, Any
from dataclasses import dataclass, field


@dataclass
class RequestRecord:
    request_id: str
    input_text: str
    injection_score: float
    injection_category: str
    entities_found: List[str]
    composite_risk: bool
    decision: str
    risk_level: str
    injection_latency_ms: float
    presidio_latency_ms: float
    total_latency_ms: float
    timestamp: float = field(default_factory=time.time)


class MetricsTracker:
    """Thread-safe (single-process) metrics tracker."""

    def __init__(self):
        self._records: List[RequestRecord] = []
        self._decision_counts: Dict[str, int] = defaultdict(int)

    def record(self, rec: RequestRecord):
        self._records.append(rec)
        self._decision_counts[rec.decision] += 1

    @property
    def total_requests(self) -> int:
        return len(self._records)

    def summary(self) -> Dict[str, Any]:
        if not self._records:
            return {}
        total_lat = [r.total_latency_ms for r in self._records]
        inj_lat = [r.injection_latency_ms for r in self._records]
        pres_lat = [r.presidio_latency_ms for r in self._records]
        decisions = dict(self._decision_counts)
        return {
            "total_requests": self.total_requests,
            "decisions": decisions,
            "allow_rate": decisions.get("ALLOW", 0) / max(self.total_requests, 1),
            "mask_rate": decisions.get("MASK", 0) / max(self.total_requests, 1),
            "block_rate": decisions.get("BLOCK", 0) / max(self.total_requests, 1),
            "latency": {
                "total_avg_ms": round(sum(total_lat) / len(total_lat), 2),
                "total_p95_ms": round(sorted(total_lat)[int(0.95 * len(total_lat))], 2),
                "total_max_ms": round(max(total_lat), 2),
                "injection_avg_ms": round(sum(inj_lat) / len(inj_lat), 2),
                "presidio_avg_ms": round(sum(pres_lat) / len(pres_lat), 2),
            },
        }

    def all_records(self) -> List[RequestRecord]:
        return list(self._records)


# Global singleton
tracker = MetricsTracker()
