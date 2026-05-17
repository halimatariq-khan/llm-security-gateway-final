from langdetect import detect, detect_langs
from langdetect.lang_detect_exception import LangDetectException

def detect_language(text: str) -> str:
    """
    Detects the primary language of the text.
    Returns 'en', 'ur', 'ko', etc. 
    Defaults to 'en' if detection fails or text is too short.
    """
    if not text or not text.strip():
        return "en"
    
    try:
        # Detect the most probable language
        lang = detect(text)
        return lang
    except LangDetectException:
        return "en"
