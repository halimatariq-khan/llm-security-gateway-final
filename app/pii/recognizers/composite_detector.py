"""
Composite Entity Detector
--------------------------
Detects dangerous combinations of PII entities in the same text.
A name + email combination is more dangerous than either alone.
 
Risk multipliers are applied to the policy engine to escalate decisions.
"""
 
from dataclasses import dataclass, field
from typing import List, Set, Tuple
 
 
# Pairs that together represent elevated risk
# Format: (entity_type_1, entity_type_2, risk_multiplier, description)
COMPOSITE_RISK_PAIRS = [
    ("PERSON",             "EMAIL_ADDRESS",      1.60, "name+email"),
    ("PERSON",             "PHONE_NUMBER",       1.50, "name+phone"),
    ("PERSON",             "CUSTOM_CNIC",        1.80, "name+cnic"),
    ("PERSON",             "CUSTOM_INTERNAL_ID", 1.50, "name+student_id"),
    ("EMAIL_ADDRESS",      "CUSTOM_API_KEY",     1.90, "email+apikey"),
    ("PERSON",             "CUSTOM_API_KEY",     1.90, "name+apikey"),
    ("EMAIL_ADDRESS",      "PHONE_NUMBER",       1.40, "email+phone"),
    ("CUSTOM_CNIC",        "CUSTOM_INTERNAL_ID", 1.70, "cnic+student_id"),
    ("CREDIT_CARD",        "PERSON",             2.00, "creditcard+name"),
    ("EMAIL_ADDRESS",      "CUSTOM_CNIC",        1.80, "email+cnic"),
]
 
 
@dataclass
class CompositeDetectionResult:
    is_composite_risk: bool = False
    composite_pairs_found: List[Tuple[str, str]] = field(default_factory=list)
    risk_multiplier: float = 1.0
    descriptions: List[str] = field(default_factory=list)
 
 
def detect_composite(entity_types: List[str]) -> CompositeDetectionResult:
    """
    Given a list of detected entity type strings, check for dangerous combinations.
    Returns a CompositeDetectionResult with the highest risk multiplier found.
    """
    entity_set: Set[str] = set(entity_types)
    found_pairs: List[Tuple[str, str]] = []
    descriptions: List[str] = []
    max_multiplier: float = 1.0
 
    for e1, e2, multiplier, desc in COMPOSITE_RISK_PAIRS:
        if e1 in entity_set and e2 in entity_set:
            found_pairs.append((e1, e2))
            descriptions.append(desc)
            if multiplier > max_multiplier:
                max_multiplier = multiplier
 
    return CompositeDetectionResult(
        is_composite_risk=len(found_pairs) > 0,
        composite_pairs_found=found_pairs,
        risk_multiplier=max_multiplier,
        descriptions=descriptions,
    )