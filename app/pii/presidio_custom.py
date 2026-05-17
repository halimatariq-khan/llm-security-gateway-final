"""
Presidio Analysis Engine
-------------------------
Wraps Microsoft Presidio with all three custom recognizers loaded,
composite entity detection, and configurable confidence thresholds.
"""

import time
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

from .recognizers import (
    ApiKeyRecognizer,
    InternalIdRecognizer,
    CnicRecognizer,
    CompositeEntityDetector,
)
from .recognizers.composite_detector import detect_composite
from .recognizers.student_id_recognizer import StudentIdRecognizer


@dataclass
class PresidioResult:
    entities_found: List[Dict[str, Any]] = field(default_factory=list)
    anonymized_text: str = ""
    composite: Any = None          # CompositeDetectionResult
    latency_ms: float = 0.0
    raw_analyzer_results: list = field(default_factory=list)


class PresidioEngine:
    """Configured Presidio engine with custom recognizers."""

    def __init__(self, config: dict):
        self.config = config
        self.min_confidence: float = config.get("presidio", {}).get("min_confidence", 0.55)
        self.entities: List[str] = config.get("presidio", {}).get("entities", [])

        # Build registry with custom recognizers
        registry = RecognizerRegistry()
        registry.load_predefined_recognizers(languages=["en"])
        registry.add_recognizer(ApiKeyRecognizer())
        registry.add_recognizer(InternalIdRecognizer())
        registry.add_recognizer(CnicRecognizer())
        registry.add_recognizer(StudentIdRecognizer())

        self.analyzer = AnalyzerEngine(registry=registry)
        self.anonymizer = AnonymizerEngine()

        # Entity-level policy overrides from config
        self.entity_overrides: Dict[str, str] = config.get("policy", {}).get("entity_overrides", {})

    def analyze(self, text: str) -> PresidioResult:
        t0 = time.perf_counter()

        # Run Presidio analysis
        analyzer_results = self.analyzer.analyze(
            text=text,
            language="en",
            entities=self.entities if self.entities else None,
            score_threshold=self.min_confidence,
        )

        latency_ms = (time.perf_counter() - t0) * 1000

        # Build structured entity list
        entities_found = []
        for r in analyzer_results:
            entities_found.append({
                "entity_type": r.entity_type,
                "start": r.start,
                "end": r.end,
                "score": round(r.score, 3),
                "value": text[r.start:r.end],
                "policy_override": self.entity_overrides.get(r.entity_type),
            })

        # Composite detection
        entity_types = [e["entity_type"] for e in entities_found]
        composite = detect_composite(entity_types)

        # Anonymize
        if analyzer_results:
            anonymized = self.anonymizer.anonymize(
                text=text,
                analyzer_results=analyzer_results,
                operators={
                    "DEFAULT": OperatorConfig("replace", {"new_value": "<REDACTED>"}),
                    "PERSON": OperatorConfig("replace", {"new_value": "<PERSON>"}),
                    "PHONE_NUMBER": OperatorConfig("replace", {"new_value": "<PHONE>"}),
                    "EMAIL_ADDRESS": OperatorConfig("replace", {"new_value": "<EMAIL>"}),
                    "CREDIT_CARD": OperatorConfig("replace", {"new_value": "<CREDIT_CARD>"}),
                    "CUSTOM_API_KEY": OperatorConfig("replace", {"new_value": "<API_KEY>"}),
                    "CUSTOM_CNIC": OperatorConfig("replace", {"new_value": "<CNIC>"}),
                    "STUDENT_ID": OperatorConfig("replace", {"new_value": "<STUDENT_ID>"}),
                },
            )
            anonymized_text = anonymized.text
        else:
            anonymized_text = text

        return PresidioResult(
            entities_found=entities_found,
            anonymized_text=anonymized_text,
            composite=composite,
            latency_ms=round(latency_ms, 3),
            raw_analyzer_results=analyzer_results,
        )
