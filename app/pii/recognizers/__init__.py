"""Recognizers package for custom Presidio entities."""
from .api_key_recognizer import ApiKeyRecognizer
from .cnic_recognizer import CnicRecognizer
from .internal_id_recognizer import InternalIdRecognizer
from .composite_detector import detect_composite, CompositeDetectionResult
 
# presidio_engine.py imports CompositeEntityDetector — stub kept for compatibility
class CompositeEntityDetector:
    pass
 
__all__ = [
    "ApiKeyRecognizer",
    "CnicRecognizer",
    "InternalIdRecognizer",
    "CompositeEntityDetector",
    "detect_composite",
    "CompositeDetectionResult",
]
 
