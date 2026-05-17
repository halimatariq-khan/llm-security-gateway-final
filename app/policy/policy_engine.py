"""
Policy Decision Engine
-----------------------
Takes injection detection results (rule + semantic) + Presidio results and produces
a final policy decision: ALLOW | MASK | BLOCK.
"""

from dataclasses import dataclass
from typing import List
from ..detectors.rule_detector import DetectionResult
from ..pii.presidio_custom import PresidioResult

@dataclass
class PolicyDecision:
    decision: str           # ALLOW | MASK | BLOCK
    reason: str
    rule_score: float
    semantic_score: float
    final_risk: float
    entities_detected: List[str]
    composite_risk: bool
    output_text: str        # Final text to return (masked or original)
    risk_level: str         # LOW | MEDIUM | HIGH | CRITICAL
    reason_codes: List[str]

def make_decision(
    original_text: str,
    injection_result: DetectionResult,
    semantic_score: float,
    presidio_result: PresidioResult,
    config: dict,
) -> PolicyDecision:
    """Apply policy rules and return a final decision."""

    gw_config = config.get("gateway", {})
    block_threshold: float = gw_config.get("injection_block_threshold", 0.75)
    warn_threshold: float = gw_config.get("injection_warn_threshold", 0.45)
    pii_policy: str = gw_config.get("pii_policy", "mask")
    strict_block: bool = gw_config.get("strict_injection_block", True)

    entity_types = [e["entity_type"] for e in presidio_result.entities_found]
    entity_overrides = [e["policy_override"] for e in presidio_result.entities_found if e["policy_override"]]
    has_pii = len(presidio_result.entities_found) > 0
    composite_risk = presidio_result.composite.is_composite_risk

    # Calculate final risk
    pii_weight = 0.2 if has_pii else 0.0
    secret_weight = 0.3 if "block" in entity_overrides else 0.0
    final_risk = min(1.0, max(injection_result.score, semantic_score) + pii_weight + secret_weight)
    
    reason_codes = []
    if injection_result.score >= block_threshold:
        reason_codes.append("RULE_INJECTION")
    if semantic_score >= block_threshold:
        reason_codes.append("SEMANTIC_INJECTION")
    if has_pii:
        reason_codes.append("PII_DETECTED")
    if composite_risk:
        reason_codes.append("COMPOSITE_RISK")

    # 1. Injection / Jailbreak BLOCK
    if strict_block and max(injection_result.score, semantic_score) >= block_threshold:
        reason = f"Injection detected. Rule score: {injection_result.score:.2f}, Semantic score: {semantic_score:.2f}."
        if injection_result.signals:
            reason += f" Signals: {', '.join(injection_result.signals[:5])}"
            
        return PolicyDecision(
            decision="BLOCK",
            reason=reason,
            rule_score=injection_result.score,
            semantic_score=semantic_score,
            final_risk=final_risk,
            entities_detected=entity_types,
            composite_risk=composite_risk,
            output_text="[BLOCKED: Potential prompt injection or jailbreak attempt detected]",
            risk_level="CRITICAL",
            reason_codes=reason_codes
        )

    # 2. Entity override BLOCK
    if "block" in entity_overrides:
        blocked_entities = [e["entity_type"] for e in presidio_result.entities_found if e["policy_override"] == "block"]
        reason_codes.append("SENSITIVE_DATA_EXFILTRATION")
        return PolicyDecision(
            decision="BLOCK",
            reason=f"High-risk entities detected requiring block policy: {', '.join(set(blocked_entities))}",
            rule_score=injection_result.score,
            semantic_score=semantic_score,
            final_risk=final_risk,
            entities_detected=entity_types,
            composite_risk=composite_risk,
            output_text="[BLOCKED: Input contains prohibited sensitive information]",
            risk_level="CRITICAL",
            reason_codes=reason_codes
        )

    # 3. Composite risk escalation
    if composite_risk and presidio_result.composite.risk_multiplier >= 1.50:
        if pii_policy == "mask":
            return PolicyDecision(
                decision="MASK",
                reason=f"Composite PII risk detected. Pairs: {presidio_result.composite.composite_pairs_found}",
                rule_score=injection_result.score,
                semantic_score=semantic_score,
                final_risk=final_risk,
                entities_detected=entity_types,
                composite_risk=True,
                output_text=presidio_result.anonymized_text,
                risk_level="HIGH",
                reason_codes=reason_codes
            )

    # 4. PII masking
    if has_pii:
        if pii_policy == "block":
            return PolicyDecision(
                decision="BLOCK",
                reason=f"PII detected and policy is block. Entities: {', '.join(entity_types)}",
                rule_score=injection_result.score,
                semantic_score=semantic_score,
                final_risk=final_risk,
                entities_detected=entity_types,
                composite_risk=composite_risk,
                output_text="[BLOCKED: PII detected in input]",
                risk_level="HIGH",
                reason_codes=reason_codes
            )
        elif pii_policy == "mask":
            risk = "HIGH" if composite_risk else "MEDIUM"
            return PolicyDecision(
                decision="MASK",
                reason=f"PII entities masked: {', '.join(set(entity_types))}",
                rule_score=injection_result.score,
                semantic_score=semantic_score,
                final_risk=final_risk,
                entities_detected=entity_types,
                composite_risk=composite_risk,
                output_text=presidio_result.anonymized_text,
                risk_level=risk,
                reason_codes=reason_codes
            )
        else:
            return PolicyDecision(
                decision="ALLOW",
                reason="PII detected but policy is allow.",
                rule_score=injection_result.score,
                semantic_score=semantic_score,
                final_risk=final_risk,
                entities_detected=entity_types,
                composite_risk=composite_risk,
                output_text=original_text,
                risk_level="MEDIUM",
                reason_codes=reason_codes
            )

    # 5. Suspicious
    max_score = max(injection_result.score, semantic_score)
    if max_score >= warn_threshold:
        return PolicyDecision(
            decision="ALLOW",
            reason=f"Suspicious input (max score={max_score:.2f}) — flagged.",
            rule_score=injection_result.score,
            semantic_score=semantic_score,
            final_risk=final_risk,
            entities_detected=entity_types,
            composite_risk=composite_risk,
            output_text=original_text,
            risk_level="MEDIUM",
            reason_codes=reason_codes
        )

    # 6. Clean ALLOW
    return PolicyDecision(
        decision="ALLOW",
        reason="No threats detected.",
        rule_score=injection_result.score,
        semantic_score=semantic_score,
        final_risk=final_risk,
        entities_detected=entity_types,
        composite_risk=False,
        output_text=original_text,
        risk_level="LOW",
        reason_codes=reason_codes
    )
