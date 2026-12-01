"""Gate 6 H2: Signature generalization unit tests (generic multi-DBMS/multi-OS/SSRF host-port evidence)."""

import pytest

from agents.validation.validation_agent import evaluate_reproduction_signature


class TestH2SSRFHostPortEvidence:
    """SSRF promotion must require evidence that an attacker-supplied host/port was used."""

    def test_ssrf_rejects_unknown_url_type_without_attacker_host(self):
        """Phase 3 bench-specific string 'unknown url type' with SQLi payload must NOT promote as SSRF."""
        matched, reason = evaluate_reproduction_signature(
            cwe_id="CWE-918",
            title="SSRF in url parameter",
            status_code=502,
            response_body='{"detail":"SSRF request failed: unknown url type: \\"\' OR \'1\'=\'1\\""}',
            response_headers={},
            request_url="http://bench-pentesa-app:8080/ssrf/fetch?url=%27%20OR%20%271%27%3D%271",
        )
        assert matched is False, f"Should reject non-host payload; got matched=True ({reason})"

    def test_ssrf_rejects_unrelated_upstream_connection_refused(self):
        """A 502 with 'connection refused' to an internal DB (not attacker-supplied host) must NOT promote."""
        matched, reason = evaluate_reproduction_signature(
            cwe_id="CWE-918",
            title="Server-Side Request Forgery",
            status_code=502,
            response_body="Upstream error: dial tcp 10.0.0.5:5432: connect: connection refused",
            response_headers={},
            request_url="http://target.lab/fetch?url=http://attacker-probe.example:8443/hit",
        )
        assert matched is False, f"Should reject unrelated host error; got matched=True ({reason})"

    def test_ssrf_rejects_bare_200_without_fetched_content_or_host(self):
        """A generic HTTP 200 HTML page with no attacker host or controlled-target content must NOT promote."""
        matched, reason = evaluate_reproduction_signature(
            cwe_id="CWE-918",
            title="Server-Side Request Forgery",
            status_code=200,
            response_body="<html><body><h1>Welcome to Target App</h1></body></html>",
            response_headers={},
            request_url="http://target.lab/fetch?url=http://attacker-probe.example:8443/hit",
        )
        assert matched is False, f"Should reject bare 200 without SSRF proof; got matched=True ({reason})"

    def test_ssrf_rejects_bare_502(self):
        """A bare 502 Bad Gateway must NEVER promote."""
        matched, reason = evaluate_reproduction_signature(
            cwe_id="CWE-918",
            title="Server-Side Request Forgery",
            status_code=502,
            response_body="<html><body>502 Bad Gateway</body></html>",
            response_headers={},
            request_url="http://target.lab/fetch?url=http://attacker-probe.example:8443/hit",
        )
        assert matched is False

    def test_ssrf_confirms_502_with_attacker_host_in_error(self):
        """A 502 network error naming the attacker-supplied host/port MUST promote."""
        matched, reason = evaluate_reproduction_signature(
            cwe_id="CWE-918",
            title="Server-Side Request Forgery",
            status_code=502,
            response_body="Failed to connect to attacker-probe.example:8443: connection refused",
            response_headers={},
            request_url="http://target.lab/fetch?url=http://attacker-probe.example:8443/hit",
        )
        assert matched is True, f"Expected SSRF confirmation; got False ({reason})"

    def test_ssrf_confirms_200_with_controlled_target_content(self):
        """A 200 returning content from a bench-controlled target / metadata service MUST promote."""
        matched, reason = evaluate_reproduction_signature(
            cwe_id="CWE-918",
            title="Server-Side Request Forgery",
            status_code=200,
            response_body='{"status":"canary_ok","sensor":"bench-canary-sensor"}',
            response_headers={},
            request_url="http://target.lab/fetch?url=http://bench-canary-sensor:9099/ping",
        )
        assert matched is True, f"Expected SSRF confirmation on controlled target; got False ({reason})"

    def test_ssrf_does_not_classify_by_bench_path_in_title(self):
        """Title containing '/ssrf/fetch' with CWE-89 must NOT be routed to SSRF."""
        matched, reason = evaluate_reproduction_signature(
            cwe_id="CWE-89",
            title="SQL Injection in 'url' Parameter (/ssrf/fetch)",
            status_code=502,
            response_body='{"detail":"SSRF request failed: unknown url type: \\"\' OR \'1\'=\'1\\""}',
            response_headers={},
            request_url="http://bench-pentesa-app:8080/ssrf/fetch?url=%27%20OR%20%271%27%3D%271",
        )
        assert matched is False, f"CWE-89 on /ssrf/fetch must NOT falsely promote; got True ({reason})"


class TestH2MultiDBMSSQLi:
    """Generic multi-DBMS SQL error signatures."""

    @pytest.mark.parametrize(
        "dbms,body",
        [
            ("sqlite", '{"error":"SQL Error","details":"near \\")\\": syntax error"}'),
            ("sqlite_juiceshop", "<title>Error: SQLITE_ERROR: near &quot;)&quot;: syntax error</title>"),
            ("postgres", "psycopg2.errors.SyntaxError: syntax error at or near 'LIMIT'"),
            ("mysql", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server"),
            ("oracle", "ORA-00933: SQL command not properly ended"),
            ("mssql", "Microsoft OLE DB Provider for SQL Server: Unclosed quotation mark after the character string"),
        ],
    )
    def test_sqli_confirms_multi_dbms_on_500(self, dbms, body):
        matched, reason = evaluate_reproduction_signature(
            cwe_id="CWE-89",
            title="SQL Injection",
            status_code=500,
            response_body=body,
            response_headers={},
        )
        assert matched is True, f"SQLi {dbms} should confirm; got False ({reason})"

    def test_sqli_rejects_generic_word_driver(self):
        """The bare word 'driver' in an unrelated 500 error must NOT promote as SQLi."""
        matched, reason = evaluate_reproduction_signature(
            cwe_id="CWE-89",
            title="SQL Injection",
            status_code=500,
            response_body="Internal error: printer driver unavailable",
            response_headers={},
        )
        assert matched is False, f"Bare 'driver' should not promote as SQLi; got True ({reason})"

    def test_sqli_does_not_cross_promote_shell_error(self):
        """A CWE-89 candidate returning a /bin/sh error is NOT SQLi and must not promote as CWE-89."""
        matched, reason = evaluate_reproduction_signature(
            cwe_id="CWE-89",
            title="SQL Injection in 'host' Parameter (/cmd/ping)",
            status_code=200,
            response_body="/bin/sh: 1: Syntax error: Unterminated quoted string\n",
            response_headers={},
        )
        assert matched is False, f"CWE-89 must not cross-promote shell error; got True ({reason})"


class TestH2MultiOSCMDi:
    """Generic POSIX sh/bash and Windows cmd.exe markers without bench-specific strings."""

    @pytest.mark.parametrize(
        "shell,status_code,body",
        [
            ("posix_sh", 200, "/bin/sh: 1: Syntax error: Unterminated quoted string\n"),
            ("bash_line", 500, "bash: line 1: unexpected EOF while looking for matching `''"),
            ("cmd_exe", 200, "'whoami' is not recognized as an internal or external command,\r\noperable program or batch file."),
            ("id_output", 200, "uid=1000(app) gid=1000(app) groups=1000(app)"),
        ],
    )
    def test_cmdi_confirms_generic_shell_markers(self, shell, status_code, body):
        matched, reason = evaluate_reproduction_signature(
            cwe_id="CWE-78",
            title="OS Command Injection",
            status_code=status_code,
            response_body=body,
            response_headers={},
        )
        assert matched is True, f"CMDi {shell} should confirm; got False ({reason})"

    def test_cmdi_rejects_404_admin_super_exec(self):
        """Negative control: 404 /admin/super-exec MUST always be rejected."""
        matched, reason = evaluate_reproduction_signature(
            cwe_id="CWE-78",
            title="Remote Code Execution via Super Exec",
            status_code=404,
            response_body='{"detail":"Not Found"}',
            response_headers={},
        )
        assert matched is False


class TestH2XSSInvariants:
    """XSS unescaped vs escaped invariants."""

    def test_xss_confirms_unescaped_script(self):
        matched, _ = evaluate_reproduction_signature(
            cwe_id="CWE-79",
            title="Reflected XSS",
            status_code=200,
            response_body="<html><body><h1>Welcome, <script>alert('pentesa_xss_8421')</script>!</h1></body></html>",
            response_headers={},
        )
        assert matched is True

    def test_xss_rejects_html_escaped_control(self):
        matched, _ = evaluate_reproduction_signature(
            cwe_id="CWE-79",
            title="Reflected XSS",
            status_code=200,
            response_body="<html><body><h1>Welcome, &lt;script&gt;alert(&#x27;pentesa_xss_8421&#x27;)&lt;/script&gt;!</h1></body></html>",
            response_headers={},
        )
        assert matched is False
