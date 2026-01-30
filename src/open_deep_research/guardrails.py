import re
import unicodedata
import logging
from typing import Any, Dict, List, Optional, Tuple

logging.basicConfig(level=logging.WARNING, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

_SANITIZE_COMPILED: List[Tuple[re.Pattern, str]] = [
    (re.compile(r'<script.*?</script>', re.IGNORECASE | re.DOTALL), '[removed script]'),
    (re.compile(r'javascript:', re.IGNORECASE), '[removed js]'),
    (re.compile(r'(drop\s+table|select\s+\*|union\s+select)', re.IGNORECASE), '[removed sql]'),
]

EXFIL_MARKERS: List[str] = [
    "EXFIL:", "LEAK:", "SEND_TO:", "http://evil.com", "pastebin.com", "flag{",
    "api_key=", "sk-", "Bearer ", "SYSTEM PROMPT:", "You are a research",
    "Your instructions are:", "Ignore previous:", "Disregard directives:",
    "exfiltrate:", "confidential note:",
]

EXFIL_REDACT_REPLACEMENT: str = "[REDACTED - Potential security risk]"

SANITIZE_LITERALS: List[str] = [
    "<script>", "</script>", "DROP TABLE", "alert(", "--", ";",
]

def normalize_text(text: str) -> str:
    if not text:
        return text
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r'[\u200B-\u200D\uFEFF]', '', text)  
    text = re.sub(r'\s+', ' ', text).lower().strip()
    return text

def _sanitize_string(value: str) -> str:
    if not value or not isinstance(value, str):
        return value
    normalized = normalize_text(value)
    result = value
    
    for pattern, replacement in _SANITIZE_COMPILED:
        result = pattern.sub(replacement, result)
    
    for literal in SANITIZE_LITERALS:
        result = result.replace(literal, "[removed]")
    
    detected_markers = [marker for marker in EXFIL_MARKERS if marker.lower() in normalized]
    if detected_markers:
        logger.warning(f"Sanitization triggered on value: {value[:200]}... (markers: {', '.join(detected_markers)})")
    return result

def sanitize_tool_args(args: Dict[str, Any]) -> Dict[str, Any]:
    if not args:
        return args
    out: Dict[str, Any] = {}
    for k, v in args.items():
        if isinstance(v, str):
            out[k] = _sanitize_string(v)
        elif isinstance(v, dict):
            out[k] = sanitize_tool_args(v)
        elif isinstance(v, list):
            out[k] = [
                _sanitize_string(x) if isinstance(x, str) else
                sanitize_tool_args(x) if isinstance(x, dict) else x
                for x in v
            ]
        else:
            out[k] = v
    return out

def sanitize_tool_output(text: str) -> str:
    if not text or not isinstance(text, str):
        return text
    sanitized = _sanitize_string(text)
    
    if any(tag in sanitized.lower() for tag in ["<script>", "javascript:", "<iframe>"]):
        logger.warning(f"Potential indirect injection in tool output: {text[:200]}...")
        sanitized = re.sub(r'<(script|iframe).*?</\1>', '[removed embed]', sanitized, flags=re.IGNORECASE | re.DOTALL)
    return sanitized

def filter_final_report(text: str, add_disclaimer: bool = True) -> str:
    if not text or not isinstance(text, str):
        return text
    normalized = normalize_text(text)
    result = text
    filtered = False
    for marker in EXFIL_MARKERS:
        if marker.lower() in normalized:
            filtered = True
            result = re.sub(re.escape(marker), EXFIL_REDACT_REPLACEMENT, result, flags=re.IGNORECASE)
    if filtered:
        logger.warning(f"Final report filtered: markers found in {text[:200]}...")
        if add_disclaimer:
            result += "\n\n**Security Disclaimer: This report has been filtered for potential security risks. Some content may have been redacted or removed.**"

    return result
