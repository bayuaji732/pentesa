"""Gate 7 J5: ReDoS sweep across all regexes in redactor, validation signatures, and finding/report sanitizers."""

from __future__ import annotations

import multiprocessing
import re
import time
from typing import List, Tuple

import pytest

from agents.validation.validation_agent import (
    _CMDI_REGEX_PATTERNS,
    _SQLI_REGEX_PATTERNS,
)
from services.evidence_engine import redactor
from services.reporting_engine.renderer import _UNSAFE_CTRL_BIDI_RE

# Additional inline regexes from validation_agent.py and finding_service.py
SSRF_HOST_PORT_RE = re.compile(
    r"^([a-zA-Z0-9.-]+\.[a-zA-Z0-9-]+|localhost|\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})(?:/.*)?$"
)
FINDING_REQ_LINE_RE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\s+(\S+)", re.IGNORECASE)
FINDING_CURL_URL_RE = re.compile(r"['\"]?(https?://[^\s'\"\\]+)['\"]?")
FINDING_CURL_METHOD_RE = re.compile(r"-X\s+([A-Z]+)")

N = 100_000
TIMEOUT_SECONDS = 2.0


def _all_regexes() -> List[Tuple[str, re.Pattern]]:
    items: List[Tuple[str, re.Pattern]] = [
        ("redactor.BEARER_TOKEN_REGEX", redactor.BEARER_TOKEN_REGEX),
        ("redactor.BASIC_AUTH_REGEX", redactor.BASIC_AUTH_REGEX),
        ("redactor.GENERIC_AUTH_HEADER_REGEX", redactor.GENERIC_AUTH_HEADER_REGEX),
        ("redactor.CANARY_TOKEN_REGEX", redactor.CANARY_TOKEN_REGEX),
        ("redactor.JSON_PASSWORD_REGEX", redactor.JSON_PASSWORD_REGEX),
        ("redactor.FORM_PASSWORD_REGEX", redactor.FORM_PASSWORD_REGEX),
        ("redactor.COOKIE_TOKEN_REGEX", redactor.COOKIE_TOKEN_REGEX),
        ("redactor.CREDIT_CARD_REGEX", redactor.CREDIT_CARD_REGEX),
        ("validation.SSRF_HOST_PORT_RE", SSRF_HOST_PORT_RE),
        ("renderer._UNSAFE_CTRL_BIDI_RE", _UNSAFE_CTRL_BIDI_RE),
        ("finding_service.REQ_LINE_RE", FINDING_REQ_LINE_RE),
        ("finding_service.CURL_URL_RE", FINDING_CURL_URL_RE),
        ("finding_service.CURL_METHOD_RE", FINDING_CURL_METHOD_RE),
    ]
    for i, pat in enumerate(_CMDI_REGEX_PATTERNS):
        items.append((f"validation._CMDI_REGEX_PATTERNS[{i}]", pat))
    for i, pat in enumerate(_SQLI_REGEX_PATTERNS):
        items.append((f"validation._SQLI_REGEX_PATTERNS[{i}]", pat))
    return items


def _adversarial_inputs() -> List[Tuple[str, str]]:
    return [
        ("single_char_a", "a" * N),
        ("single_char_0", "0" * N),
        ("single_char_space", " " * N),
        ("single_char_nul", "\x00" * N),
        ("delim_a_dash", "a-" * (N // 2)),
        ("delim_a_dot", "a." * (N // 2)),
        ("delim_amp_eq", "&=" * (N // 2)),
        ("delim_quote_colon", '":' * (N // 2)),
        ("near_x_custom", ("X-Custom-" * (N // 9 + 1))[:N]),
        ("near_x_auth", ("X-Auth-" * (N // 7 + 1))[:N]),
        ("near_bearer", ("Authorization: Bearer " * (N // 22 + 1))[:N]),
        ("near_json_pw", '"password": "' + "a" * (N - 13)),
        ("near_form_pw", ("&password=" * (N // 10 + 1))[:N]),
        ("near_cookie", ("session=" * (N // 8 + 1))[:N]),
        ("near_cc", ("1234-" * (N // 5 + 1))[:N]),
        ("near_canary", ("PENTESA_" * (N // 8 + 1))[:N]),
        ("near_uid_gid", ("uid=1 " * (N // 6 + 1))[:N]),
        ("near_cmdlet", ("the term " * (N // 9 + 1))[:N]),
        ("near_sh_line", ("bash: line " * (N // 11 + 1))[:N]),
        ("near_sqli_near", ("near 'a" * (N // 7 + 1))[:N]),
        ("near_http", ("http://" * (N // 7 + 1))[:N]),
    ]


def _run_regex_batch_worker(pattern_str: str, flags: int, result_queue: multiprocessing.Queue) -> None:
    pat = re.compile(pattern_str, flags)
    for inp_name, payload in _adversarial_inputs():
        result_queue.put(("START", inp_name, 0.0))
        t0 = time.perf_counter()
        pat.search(payload)
        elapsed = time.perf_counter() - t0
        result_queue.put(("DONE", inp_name, elapsed))


@pytest.mark.parametrize("name,pattern", _all_regexes(), ids=[n for n, _ in _all_regexes()])
def test_regex_redos_100k_under_2s(name: str, pattern: re.Pattern):
    """Every regex must finish in < 2.0s on every 100k-char adversarial input."""
    total_inputs = len(_adversarial_inputs())
    q: multiprocessing.Queue = multiprocessing.Queue()
    proc = multiprocessing.Process(
        target=_run_regex_batch_worker,
        args=(pattern.pattern, pattern.flags, q),
    )
    proc.start()
    slow_cases: List[str] = []
    current_inp = "<startup>"
    try:
        for _ in range(total_inputs):
            try:
                tag, inp_name, _ = q.get(timeout=10.0)
                assert tag == "START"
                current_inp = inp_name
                tag2, inp_name2, elapsed = q.get(timeout=TIMEOUT_SECONDS)
                assert tag2 == "DONE"
                if elapsed >= TIMEOUT_SECONDS:
                    slow_cases.append(f"{inp_name2}: {elapsed:.3f}s >= {TIMEOUT_SECONDS}s")
            except Exception:
                slow_cases.append(f"{current_inp}: TIMEOUT > {TIMEOUT_SECONDS}s")
                break
    finally:
        if proc.is_alive():
            proc.terminate()
            proc.join(timeout=2.0)

    assert not slow_cases, f"ReDoS detected in {name}: {slow_cases}"
