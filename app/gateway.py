"""
Gateway Pipeline Orchestrator
-------------------------------
Wires together: 
LanguageDetector -> RuleDetector -> SemanticDetector -> PresidioEngine -> PolicyEngine
"""

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .detectors.rule_detector import detect_injection, DetectionResult
from .detectors.semantic_detector import detect_semantic
from .pii.presidio_custom import PresidioEngine, PresidioResult
from .policy.policy_engine import make_decision, PolicyDecision
from .utils.language_detector import detect_language
from .metrics import tracker, RequestRecord

@dataclass
class GatewayResponse:
    input_id: str
    language: str
    rule_score: float
    semantic_score: float
    pii_entities: List[Dict[str, Any]]
    final_risk: float
    decision: str
    safe_text: Optional[str]
    reason_codes: List[str]
    latency_ms: float
    
    # Keeping old fields as internal or for metrics if needed, but not in to_dict output
    def to_dict(self) -> Dict[str, Any]:
        return {
            "input_id": self.input_id,
            "language": self.language,
            "rule_score": round(self.rule_score, 2),
            "semantic_score": round(self.semantic_score, 2),
            "pii_entities": self.pii_entities,
            "final_risk": round(self.final_risk, 2),
            "decision": self.decision,
            "safe_text": self.safe_text,
            "reason_codes": self.reason_codes,
            "latency_ms": round(self.latency_ms, 2)
        }



class SecurityGateway:
    """Main entry point for the LLM security pipeline."""

    def __init__(self, config: dict):
        self.config = config
        self.presidio = PresidioEngine(config)

    def process(self, text: str) -> GatewayResponse:
        input_id = f"case_{str(uuid.uuid4())[:8]}"
        t_total_start = time.perf_counter()

        # Language Detection
        language = detect_language(text)

        # Stage 1 — Injection Detection (Rule-based)
        t0 = time.perf_counter()
        rule_result: DetectionResult = detect_injection(text)
        rule_latency = (time.perf_counter() - t0) * 1000

        # Stage 1.5 — Semantic Detection (ML-based)
        t1 = time.perf_counter()
        semantic_score = detect_semantic(text)
        semantic_latency = (time.perf_counter() - t1) * 1000

        # Stage 2 — Presidio PII Analysis
        presidio_result: PresidioResult = self.presidio.analyze(text)

        # Stage 3 — Policy Decision
        decision: PolicyDecision = make_decision(text, rule_result, semantic_score, presidio_result, self.config)

        total_latency = (time.perf_counter() - t_total_start) * 1000

        # Reformat PII entities for output
        pii_entities = []
        for e in presidio_result.entities_found:
            pii_entities.append({
                "type": e["entity_type"],
                "text": e["value"],
                "score": e["score"]
            })

        safe_text = None if decision.decision == "BLOCK" else decision.output_text

        # Record metrics (keeping old tracker working for backward compatibility or metrics endpoint)
        max_score = max(rule_result.score, semantic_score)
        tracker.record(RequestRecord(
            request_id=input_id,
            input_text=text[:200],
            injection_score=max_score,
            injection_category=rule_result.category if rule_result.score >= semantic_score else "semantic_injection",
            entities_found=decision.entities_detected,
            composite_risk=decision.composite_risk,
            decision=decision.decision,
            risk_level=decision.risk_level,
            injection_latency_ms=round(rule_latency + semantic_latency, 3),
            presidio_latency_ms=round(presidio_result.latency_ms, 3),
            total_latency_ms=round(total_latency, 3),
        ))

        return GatewayResponse(
            input_id=input_id,
            language=language,
            rule_score=rule_result.score,
            semantic_score=semantic_score,
            pii_entities=pii_entities,
            final_risk=decision.final_risk,
            decision=decision.decision,
            safe_text=safe_text,
            reason_codes=decision.reason_codes,
            latency_ms=total_latency
        )
