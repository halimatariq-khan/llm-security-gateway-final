from typing import List, Optional
from presidio_analyzer import RecognizerResult, PatternRecognizer, Pattern

class StudentIdRecognizer(PatternRecognizer):
    """
    Recognizes local university student IDs.
    Example: FA21-BCS-123
    """

    ENTITIES = ["STUDENT_ID"]

    # Simple regex for typical format: 2 letters, 2 digits - 3 letters - 3+ digits
    # e.g., FA21-BCS-123
    PATTERNS = [
        Pattern(
            "Student ID (FA21-BCS-123)",
            r"\b[A-Za-z]{2}\d{2}-[A-Za-z]{3}-\d{3,4}\b",
            0.6,
        )
    ]

    CONTEXT = [
        "student id",
        "registration",
        "reg no",
        "roll no",
        "roll number",
        "university id",
        "student"
    ]

    def __init__(self, patterns: Optional[List[Pattern]] = None, context: Optional[List[str]] = None):
        patterns = patterns if patterns else self.PATTERNS
        context = context if context else self.CONTEXT
        super().__init__(
            supported_entity="STUDENT_ID",
            patterns=patterns,
            context=context,
            supported_language="en",
        )
