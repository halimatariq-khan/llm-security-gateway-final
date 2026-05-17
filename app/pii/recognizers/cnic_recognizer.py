"""Custom Presidio recognizer for Pakistani CNIC numbers."""
 
from presidio_analyzer import PatternRecognizer, Pattern
 
 
class CnicRecognizer(PatternRecognizer):
    """
    Detects Pakistani Computerised National Identity Card (CNIC) numbers.
    Format: DDDDD-DDDDDDD-D  (5 digits, hyphen, 7 digits, hyphen, 1 digit)
    Example: 35202-1234567-1
    """
 
    PATTERNS = [
        Pattern("CNIC_WITH_DASHES",  r"\b\d{5}-\d{7}-\d\b",   0.95),
        Pattern("CNIC_NO_DASHES",    r"\b\d{13}\b",             0.60),  # lower — 13-digit numbers are common
    ]
 
    CONTEXT_WORDS = [
        "cnic", "national", "identity", "id", "card",
        "nadra", "pakistan", "pakistani", "identity card",
    ]
 
    def __init__(self):
        super().__init__(
            supported_entity="CUSTOM_CNIC",
            patterns=self.PATTERNS,
            context=self.CONTEXT_WORDS,
            supported_language="en",
        )