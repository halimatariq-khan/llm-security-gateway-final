"""
Custom Recognizer #1 — API Key Recognizer
------------------------------------------
Detects common API key / secret token patterns such as:
  - OpenAI-style keys: sk-[A-Za-z0-9]{32,}
  - Bearer tokens
  - Generic hex secrets / UUIDs used as tokens
  - AWS-style access keys: AKIA[0-9A-Z]{16}
  - GitHub personal access tokens: ghp_xxx, github_pat_xxx

Includes context-aware confidence calibration: if keywords like
'api_key', 'secret', 'token', 'authorization' appear near the match,
confidence is boosted.
"""

import re
from typing import List, Optional
from presidio_analyzer import PatternRecognizer, Pattern, RecognizerResult, AnalysisExplanation


class ApiKeyRecognizer(PatternRecognizer):
    """Detects API keys and secret tokens in text."""

    ENTITY_TYPE = "CUSTOM_API_KEY"

    PATTERNS = [
        Pattern(
            name="openai_api_key",
            regex=r'\bsk-[A-Za-z0-9]{32,64}\b',
            score=0.95,
        ),
        Pattern(
            name="aws_access_key",
            regex=r'\bAKIA[0-9A-Z]{16}\b',
            score=0.95,
        ),
        Pattern(
            name="github_pat",
            regex=r'\bghp_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b',
            score=0.95,
        ),
        Pattern(
            name="bearer_token",
            regex=r'Bearer\s+[A-Za-z0-9\-._~+/]{20,}={0,2}',
            score=0.90,
        ),
        Pattern(
            name="generic_hex_secret",
            regex=r'\b[0-9a-fA-F]{32,64}\b',
            score=0.55,
        ),
        Pattern(
            name="generic_api_key_assignment",
            regex=r'(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token)\s*[=:]\s*["\']?([A-Za-z0-9\-_]{16,})["\']?',
            score=0.85,
        ),
    ]

    CONTEXT_KEYWORDS = [
        "api", "key", "token", "secret", "authorization",
        "auth", "credential", "password", "apikey", "access",
    ]

    def __init__(self):
        super().__init__(
            supported_entity=self.ENTITY_TYPE,
            patterns=self.PATTERNS,
            context=self.CONTEXT_KEYWORDS,
            supported_language="en",
            name="ApiKeyRecognizer",
        )

    def analyze(self, text: str, entities: List[str], nlp_artifacts=None) -> List[RecognizerResult]:
        results = super().analyze(text, entities, nlp_artifacts)
        # Context-aware confidence calibration
        calibrated = []
        lower = text.lower()
        context_found = any(kw in lower for kw in self.CONTEXT_KEYWORDS)
        for result in results:
            new_score = result.score
            if context_found:
                # Boost low-confidence generic matches when context supports it
                if result.score < 0.70:
                    new_score = min(result.score + 0.15, 0.95)
            else:
                # Penalise generic hex matches with no context
                if "hex" in (result.analysis_explanation.pattern_name if result.analysis_explanation else ""):
                    new_score = max(result.score - 0.20, 0.10)
            calibrated.append(RecognizerResult(
                entity_type=result.entity_type,
                start=result.start,
                end=result.end,
                score=new_score,
                analysis_explanation=result.analysis_explanation,
                recognition_metadata=result.recognition_metadata,
            ))
        return calibrated
