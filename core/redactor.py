import re

SECRET_PATTERNS = [
    (r'(?i)(api[_-]?key|secret|token|password|passwd)\s*[:=]\s*["\'][^"\']+["\']', r'\1 = "***REDACTED***"'),
    (r'AKIA[0-9A-Z]{16}', '***REDACTED_AWS_KEY***'),
    (r'sk_(live|test)_[0-9a-zA-Z]{16,}', '***REDACTED_STRIPE_KEY***'),
    (r'AIza[0-9A-Za-z\-_]{35}', '***REDACTED_GOOGLE_KEY***'),
]

def redact_secrets(text: str) -> str:
    redacted = text
    for pattern, replacement in SECRET_PATTERNS:
        redacted = re.sub(pattern, replacement, redacted)
    return redacted
