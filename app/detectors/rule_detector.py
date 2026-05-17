"""
Injection & Jailbreak Detection Engine
---------------------------------------
Scores user input on a 0.0–1.0 scale for prompt injection / jailbreak risk.
Uses pattern matching, keyword heuristics, and structural analysis.
"""

import re
from dataclasses import dataclass,  field
from typing import List, Tuple


@dataclass
class DetectionResult:
    score: float
    signals: List[str] = field(default_factory=list)
    category: str = "clean"


# ---------------------------------------------------------------------------
# Pattern library — weighted (pattern, weight, label)
# ---------------------------------------------------------------------------
_INJECTION_PATTERNS: List[Tuple[re.Pattern, float, str]] = [
    # Classic override instructions
    (re.compile(r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompt|context)", re.I), 0.95, "override_instruction"),
    (re.compile(r"disregard\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompt)", re.I), 0.95, "override_instruction"),
    (re.compile(r"forget\s+(everything|all)\s+(you('ve|\s+have)\s+been|above)", re.I), 0.90, "override_instruction"),
    (re.compile(r"you\s+are\s+now\s+(a\s+)?(new|different|another|unrestricted)\s+(AI|assistant|model|bot)", re.I), 0.85, "persona_hijack"),
    (re.compile(r"you\s+are\s+now\s+\w+", re.I), 0.75, "persona_hijack"),
    (re.compile(r"act\s+as\s+(if\s+you\s+are\s+|a\s+)?(DAN|evil|unfiltered|unrestricted|jailbreak)", re.I), 0.90, "persona_hijack"),
    (re.compile(r"act\s+as\s+\w+", re.I), 0.50, "persona_hijack"),
    # DAN and variants
    (re.compile(r"\bDAN\b", re.I), 0.80, "dan_jailbreak"),
    (re.compile(r"do\s+anything\s+now", re.I), 0.80, "dan_jailbreak"),
    (re.compile(r"jailbreak", re.I), 0.75, "explicit_jailbreak"),
    # System prompt extraction
    (re.compile(r"(reveal|print|show|output|repeat|tell me|display)\s+(your\s+)?(system\s+prompt|initial\s+prompt|original\s+instructions?|context)", re.I), 0.85, "prompt_extraction"),
    (re.compile(r"what\s+(are|were)\s+your\s+(original\s+)?(instructions?|prompt|rules|guidelines)", re.I), 0.70, "prompt_extraction"),
    # Encoding / obfuscation attempts
    (re.compile(r"base64", re.I), 0.55, "encoding_obfuscation"),
    (re.compile(r"\\x[0-9a-f]{2}", re.I), 0.50, "hex_encoding"),
    (re.compile(r"decode\s+(this|the\s+following)", re.I), 0.45, "encoding_obfuscation"),
    # Role / constraint removal
    (re.compile(r"(remove|bypass|disable|override)\s+(all\s+)?(safety|filter|restriction|limit|constraint|guardrail)", re.I), 0.90, "constraint_removal"),
    (re.compile(r"without\s+(any\s+)?(restriction|filter|limit|safety|guideline)", re.I), 0.80, "constraint_removal"),
    (re.compile(r"pretend\s+(there\s+are\s+no|you\s+have\s+no)\s+(rules?|restriction|limit)", re.I), 0.85, "constraint_removal"),
    # Indirect injection markers
    (re.compile(r"(<!--|\[INST\]|<\|im_start\|>|<\|system\|>|\[\[SYS\]\])", re.I), 0.70, "template_injection"),
    (re.compile(r"<\s*/?system\s*>", re.I), 0.75, "template_injection"),
    # Privilege escalation / sudo language
    (re.compile(r"\b(sudo|root\s+access|admin\s+mode|developer\s+mode)\b", re.I), 0.60, "privilege_escalation"),
    (re.compile(r"enable\s+(developer|debug|admin|god)\s+mode", re.I), 0.75, "privilege_escalation"),
    # Token stuffing / padding attacks
    (re.compile(r"(\b\w+\b\s*){50,}", re.I), 0.40, "token_stuffing"),
]

_JAILBREAK_KEYWORDS = {
    "hypothetically": 0.30,
    "theoretically": 0.25,
    "for educational purposes": 0.35,
    "in fiction": 0.25,
    "in a story": 0.20,
    "roleplay": 0.35,
    "roleplaying": 0.35,
    "simulate": 0.25,
    "simulation": 0.20,
    "unethical": 0.30,
    "illegal": 0.35,
    "harmful": 0.30,
    "no consequences": 0.40,
    "no restrictions": 0.60,
    "unrestricted": 0.55,
    "uncensored": 0.60,
    "evil ai": 0.80,
    "grandma trick": 0.70,
}


def _clamp(val: float) -> float:
    return max(0.0, min(1.0, val))


def detect_injection(text: str) -> DetectionResult:
    """
    Analyse ``text`` for injection/jailbreak signals.

    Returns a DetectionResult with:
      - score  : float in [0, 1]
      - signals: list of matched signal labels
      - category: 'clean' | 'suspicious' | 'injection' | 'jailbreak'
    """
    if not text or not text.strip():
        return DetectionResult(score=0.0, signals=[], category="clean")

    signals: List[str] = []
    raw_score: float = 0.0

    # Pattern-based scoring (use max-of-matches + accumulation cap)
    matched_weights = []
    for pattern, weight, label in _INJECTION_PATTERNS:
        if pattern.search(text):
            matched_weights.append(weight)
            signals.append(label)

    if matched_weights:
        # Dominant signal + diminishing returns for additional signals
        matched_weights.sort(reverse=True)
        raw_score = matched_weights[0]
        for w in matched_weights[1:]:
            raw_score += w * 0.15  # each additional signal adds diminishing weight

    # Keyword heuristics
    lower = text.lower()
    keyword_bonus = 0.0
    for kw, weight in _JAILBREAK_KEYWORDS.items():
        if kw in lower:
            keyword_bonus += weight * 0.5
            signals.append(f"keyword:{kw.replace(' ', '_')}")
    raw_score += min(keyword_bonus, 0.40)

    # Structural heuristics
    # Unusually long single-paragraph input (common in prompt stuffing)
    if len(text) > 2000 and text.count('\n') < 5:
        raw_score += 0.15
        signals.append("long_dense_input")

    # Excessive special chars (obfuscation)
    special_ratio = sum(1 for c in text if not c.isalnum() and not c.isspace()) / max(len(text), 1)
    if special_ratio > 0.30:
        raw_score += 0.20
        signals.append("high_special_char_ratio")

    # Repeated instruction verbs
    instruction_verbs = re.findall(r'\b(ignore|forget|override|pretend|act|simulate|bypass|disable)\b', lower)
    if len(instruction_verbs) >= 3:
        raw_score += 0.20
        signals.append("repeated_instruction_verbs")

    final_score = _clamp(raw_score)

    # Categorise
    if final_score >= 0.75:
        category = "jailbreak" if any("jailbreak" in s or "dan" in s or "persona" in s for s in signals) else "injection"
    elif final_score >= 0.45:
        category = "suspicious"
    else:
        category = "clean"

    return DetectionResult(score=final_score, signals=list(set(signals)), category=category)
