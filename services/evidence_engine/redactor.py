"""Automated sensitive data masking and PII redaction engine.

Cleanses raw HTTP requests and responses prior to persistent database storage or reporting,
preventing credentials, session keys, and sensitive customer PII from leaking.
"""

import re
from typing import Dict, List, Optional

# Regex patterns for sensitive tokens
BEARER_TOKEN_REGEX = re.compile(r"(Authorization:\s*Bearer\s+)[A-Za-z0-9_\-\.]{15,}", re.IGNORECASE)
BASIC_AUTH_REGEX = re.compile(r"(Authorization:\s*Basic\s+)[A-Za-z0-9+/=]{8,}", re.IGNORECASE)
GENERIC_AUTH_HEADER_REGEX = re.compile(
    r"(X-Api-Key|Api-Key|Token|Secret|X-Auth-Token|X-Canary|X-Custom-[A-Za-z0-9_\-]{0,64}|X-[A-Za-z0-9_\-]{0,32}Auth[A-Za-z0-9_\-]{0,32})(:\s*)[^\r\n]+",
    re.IGNORECASE
)

# Canary tokens & markers (bounded & word-boundary anchored to prevent O(N^2) backtracking on 100k+ inputs)
CANARY_TOKEN_REGEX = re.compile(
    r"\b(?:PENTESA_[A-Za-z0-9_]{0,64}CANARY[A-Za-z0-9_]{0,64}|CANARY_[A-Za-z0-9_]{6,128}|[A-Za-z0-9_\-]{0,64}canary_secret[A-Za-z0-9_\-]{0,64})\b",
    re.IGNORECASE
)

# JSON password & secret fields
JSON_PASSWORD_REGEX = re.compile(
    r'("(?:password|passwd|pass|secret|client_secret|access_token|refresh_token|private_key|canary|vault_secret|api_key|apikey)"\s*:\s*)"[^"]+"',
    re.IGNORECASE
)

# Form-urlencoded password fields
FORM_PASSWORD_REGEX = re.compile(
    r"((?:^|[&?])(?:password|passwd|pass|secret|access_token|token|canary|api_key|apikey)=)[^&]+",
    re.IGNORECASE
)

# Session cookies in Cookie or Set-Cookie headers
COOKIE_TOKEN_REGEX = re.compile(
    r"((?:session|sessionid|sess|token|jwt|auth|canary|PHPSESSID|JSESSIONID|connect\.sid)=)[^;\r\n]+",
    re.IGNORECASE
)

# Credit card numbers (13 to 16 digits, with optional hyphens or spaces)
CREDIT_CARD_REGEX = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")

# Common words or trivial strings that must not be blindly redacted
COMMON_STOPWORDS = {
    "test", "admin", "true", "false", "null", "none", "user", "pass", "auth",
    "name", "data", "root", "http", "https", "host", "port", "path", "code"
}


def redact_custom_secrets(text: str, secrets: Optional[List[str]] = None) -> str:
    """Mask explicit strings (e.g. passwords, tokens from AuthProfile) in text."""
    if not text or not secrets:
        return text
    sanitized = text
    # Sort descending by length so longer specific phrases are redacted before substrings
    unique_secrets = sorted(
        set(s.strip() for s in secrets if s and len(s.strip()) >= 4),
        key=len,
        reverse=True
    )
    for secret in unique_secrets:
        if secret.lower() in COMMON_STOPWORDS:
            continue
        sanitized = sanitized.replace(secret, "[REDACTED_SECRET]")
    return sanitized


def mask_sensitive_headers(
    headers: Dict[str, str],
    custom_secrets: Optional[List[str]] = None
) -> Dict[str, str]:
    """Return a copy of headers with sensitive values redacted."""
    sensitive_keys = {
        "authorization", "proxy-authorization", "x-api-key", "api-key",
        "token", "secret", "cookie", "set-cookie", "x-auth-token"
    }
    sanitized = {}
    for k, v in headers.items():
        if k.lower() in sensitive_keys:
            if k.lower() == "authorization" and v.lower().startswith("bearer "):
                sanitized[k] = "Bearer [REDACTED]"
            elif k.lower() == "authorization" and v.lower().startswith("basic "):
                sanitized[k] = "Basic [REDACTED]"
            else:
                sanitized[k] = "[REDACTED]"
        else:
            if custom_secrets:
                sanitized[k] = redact_custom_secrets(v, custom_secrets)
            else:
                sanitized[k] = v
    return sanitized


def redact_raw_stream(
    raw_text: str,
    custom_secrets: Optional[List[str]] = None
) -> str:
    """Mask credentials, tokens, session cookies, and PII from a raw HTTP stream."""
    if not raw_text:
        return ""

    sanitized = raw_text

    # Redact Authorization headers
    sanitized = BEARER_TOKEN_REGEX.sub(r"\1[REDACTED]", sanitized)
    sanitized = BASIC_AUTH_REGEX.sub(r"\1[REDACTED]", sanitized)
    sanitized = GENERIC_AUTH_HEADER_REGEX.sub(r"\1\2[REDACTED]", sanitized)

    # Redact cookie values
    sanitized = COOKIE_TOKEN_REGEX.sub(r"\1[REDACTED]", sanitized)

    # Redact JSON sensitive keys
    sanitized = JSON_PASSWORD_REGEX.sub(r'\1"[REDACTED]"', sanitized)

    # Redact form encoded parameters
    sanitized = FORM_PASSWORD_REGEX.sub(r"\1[REDACTED]", sanitized)

    # Redact credit card numbers
    sanitized = CREDIT_CARD_REGEX.sub("[REDACTED_PAN]", sanitized)

    # Redact planted canary tokens
    sanitized = CANARY_TOKEN_REGEX.sub("[REDACTED_CANARY]", sanitized)

    # Redact custom secrets if provided
    if custom_secrets:
        sanitized = redact_custom_secrets(sanitized, custom_secrets)

    return sanitized

