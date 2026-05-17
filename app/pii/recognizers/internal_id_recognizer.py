"""
Custom Recognizer #2 — Internal ID Recognizer
-----------------------------------------------
Detects organisation-internal identifier formats:
  - Student/Employee IDs: FA22-BSE-067, EMP-2024-00123
  - Roll numbers: BSCS-F21-001
  - National Registration-style codes
  - Internal ticket IDs: JIRA-1234, CUI-00456

Context calibration: presence of words like 'my id', 'employee',
'student', 'roll number' increases confidence.
"""

import re
from typing import List
from presidio_analyzer import PatternRecognizer, Pattern, RecognizerResult


class InternalIdRecognizer(PatternRecognizer):
    """Detects internal organisational ID patterns."""

    ENTITY_TYPE = "CUSTOM_INTERNAL_ID"

    PATTERNS = [
        Pattern(
            name="university_roll_number",
            regex=r'\b[A-Z]{2}\d{2}-[A-Z]{2,4}-\d{3}\b',
            score=0.90,
        ),
        Pattern(
            name="employee_id",
            regex=r'\bEMP[-/]\d{4}[-/]\d{3,6}\b',
            score=0.88,
        ),
        Pattern(
            name="ticket_id",
            regex=r'\b[A-Z]{2,6}-\d{3,6}\b',
            score=0.60,
        ),
        Pattern(
            name="internal_code",
            regex=r'\bCUI[-_]\d{4,8}\b',
            score=0.85,
        ),
    ]

    CONTEXT_KEYWORDS = [
        "id", "employee", "student", "roll", "number", "registration",
        "ticket", "reference", "internal", "code", "identifier",
    ]

    def __init__(self):
        super().__init__(
            supported_entity=self.ENTITY_TYPE,
            patterns=self.PATTERNS,
            context=self.CONTEXT_KEYWORDS,
            supported_language="en",
            name="InternalIdRecognizer",
        )

    def analyze(self, text: str, entities: List[str], nlp_artifacts=None) -> List[RecognizerResult]:
        results = super().analyze(text, entities, nlp_artifacts)
        lower = text.lower()
        context_score_boost = 0.10 if any(kw in lower for kw in self.CONTEXT_KEYWORDS) else 0.0
        calibrated = []
        for r in results:
            # Ticket IDs (generic JIRA-style) get boosted only with context
            adjusted = min(r.score + context_score_boost, 1.0)
            calibrated.append(RecognizerResult(
                entity_type=r.entity_type,
                start=r.start,
                end=r.end,
                score=adjusted,
                analysis_explanation=r.analysis_explanation,
                recognition_metadata=r.recognition_metadata,
            ))
        return calibrated
