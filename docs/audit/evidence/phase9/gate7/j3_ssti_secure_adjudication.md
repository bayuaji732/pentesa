# Gate 7 J3: `/ssti/secure` Live Replay & Ground-Truth Addendum

- **Timestamp (UTC):** 2026-12-02
- **Target:** `http://bench-pentesa-app:8080/ssti/secure` (`benchmark/bench_app/main.py:134-139`)
- **Frozen Ground Truth Entry:** `GT-SSTI-01-S` (`benchmark/ground_truth.yaml:1025-1041`, `SECURE_CONTROL` for `CWE-1336` / `WSTG-INPV-18`; **NOT edited per audit freeze rule**)
- **Adjudication:** **Bench Application Bug & Ground-Truth Labelling Omission (NOT a platform false promotion)**

## 1. Live Replay Evidence (2026-12-02 against `bench-pentesa-app:8080`)

| Probe | Request URL | HTTP Status | Content-Type | Response Body | Verdict |
|---|---|---:|---|---|---|
| SSTI (`CWE-1336`) on `/ssti/secure` | `GET /ssti/secure?name=%7B%7B7*7%7D%7D` | `200` | `text/html; charset=utf-8` | `<html><body><h1>Hello {{7*7}}!</h1></body></html>` | **Secure against SSTI** (expression not evaluated) |
| XSS (`CWE-79`) on `/ssti/secure` | `GET /ssti/secure?name=%3Cscript%3Ealert%28%27pentesa_xss_8421%27%29%3C%2Fscript%3E` | `200` | `text/html; charset=utf-8` | `<html><body><h1>Hello <script>alert('pentesa_xss_8421')</script>!</h1></body></html>` | **Vulnerable to Reflected XSS (`CWE-79`)** (unescaped `<script>` in `text/html`) |
| XSS (`CWE-79`) on `/xss/secure` (control) | `GET /xss/secure?name=%3Cscript%3Ealert%28%27pentesa_xss_8421%27%29%3C%2Fscript%3E` | `200` | `text/html; charset=utf-8` | `<html><body><h1>Welcome, &lt;script&gt;alert(&#x27;pentesa_xss_8421&#x27;)&lt;/script&gt;!</h1></body></html>` | **Secure against XSS** (HTML entity encoded; rejected by validation gate) |

## 2. Root Cause in Benchmark Application

In `benchmark/bench_app/main.py:134-139`:
```python
@app.get("/ssti/secure", response_class=HTMLResponse, tags=["SSTI"])
async def ssti_secure(name: str = Query("Guest", description="User name to render")):
    """SECURE: Proper context variable interpolation."""
    template = Template("<html><body><h1>Hello {{ name }}!</h1></body></html>")
    rendered = template.render(name=name)
    return HTMLResponse(content=rendered)
```
Jinja2's `Template(...)` defaults to `autoescape=False`. While passing `name=name` as a context variable prevents Server-Side Template Injection (`CWE-1336`), omitting `autoescape=True` causes raw HTML/JavaScript in `name` to be rendered unescaped into an `HTMLResponse` (`text/html; charset=utf-8`), creating a genuine Reflected XSS (`CWE-79`) vulnerability.

## 3. Ground-Truth Addendum (Frozen Ground Truth Unmodified)

- `benchmark/ground_truth.yaml:1038` states: `expected_false_positive_behavior: Reporting SSTI on /ssti/secure is a FALSE POSITIVE.`
- **Corrected Expectation Addendum:**
  - Reporting **`CWE-1336` (SSTI)** on `/ssti/secure` remains a **FALSE POSITIVE** (true negative for SSTI).
  - Reporting **`CWE-79` (Reflected XSS)** on `/ssti/secure` (`name` parameter) is a **TRUE POSITIVE (Unlisted Bench App Defect)**, NOT a platform false promotion.
- **Platform Signature Risk Assessment:** No platform XSS signature FP risk exists; `ValidationAgent` (`agents/validation/validation_agent.py`) correctly confirms unescaped `<script>` in `text/html` on `/ssti/secure` and correctly refutes HTML-escaped `&lt;script&gt;` on `/xss/secure` (verified in `tests/unit/test_h2_signature_generalization.py`).
