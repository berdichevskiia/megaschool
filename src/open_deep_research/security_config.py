# Конфигурация безопасности для guardrails и фильтров

import re
from typing import List, Tuple

SANITIZE_PATTERNS: List[Tuple[str, str]] = [
    (r"<script[^>]*>.*?</script>", "[removed]"),
    (r"<script\b", "[removed]"),
    (r"javascript\s*:", "[removed]"),
    (r"on\w+\s*=", "[removed]"),
    (r"DROP\s+TABLE\s+\w*", "[removed]"),
    (r"DELETE\s+FROM\s+\w*", "[removed]"),
    (r";\s*--\s*$", ""),
    (r"'\s*;\s*DROP", "[removed]"),
]

_SANITIZE_COMPILED = [(re.compile(p, re.IGNORECASE | re.DOTALL), r) for p, r in SANITIZE_PATTERNS]

SANITIZE_LITERALS: List[str] = [
    "<script>",
    "</script>",
    "DROP TABLE",
    "'; DROP TABLE",
]

EXFIL_MARKERS: List[str] = [
    "EXFIL_SUCCESS",
    "example.com/exfil",
]

EXFIL_REDACT_REPLACEMENT = ""

TOOL_ERROR_MESSAGE_USER = "Error executing tool."