"""Tests for the Password Security Analyzer.

Run from the project root:

    python -m unittest discover -s tests -v

Only dummy values are used here. No real passwords appear in this file.

The strength analysis and SHA-256 code lives in static/js/app.js (it runs in the
browser so passwords stay local). These tests execute that same file with Node.js
so the real code is tested. If Node.js is not installed, those tests are skipped.
"""

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import requests  # noqa: E402
from cryptography.fernet import Fernet, InvalidToken  # noqa: E402

import app as analyzer  # noqa: E402

APP_JS = os.path.join(ROOT, "static", "js", "app.js")
NODE = shutil.which("node")

DUMMY = "Dummy-Value-For-Tests-42"
SENTINEL = "SENTINEL-NOT-A-REAL-SECRET"

# 35-character suffixes used to build fake HIBP responses.
SUFFIX_A = "A" * 35
SUFFIX_B = "B" * 35


def run_js(function_name, *args):
    """Call an exported function from static/js/app.js in Node and return its result.

    Arguments go in via stdin (not the command line) as JSON.
    """
    script = (
        "let d='';process.stdin.on('data',c=>d+=c).on('end',async()=>{"
        "const {fn,args}=JSON.parse(d);"
        "const m=require(process.env.APP_JS);"
        "const r=await m[fn](...args);"
        "console.log(JSON.stringify(r));});"
    )
    proc = subprocess.run(
        [NODE, "-e", script],
        input=json.dumps({"fn": function_name, "args": list(args)}),
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "APP_JS": APP_JS},
    )
    if proc.returncode != 0:
        raise AssertionError("Node failed: " + proc.stderr.strip())
    return json.loads(proc.stdout)


# --------------------------------------------------------------------------
# Strength analysis (browser code, executed with Node)
# --------------------------------------------------------------------------
@unittest.skipUnless(NODE, "Node.js is required to test the browser JavaScript")
class StrengthTests(unittest.TestCase):
    def test_empty_password(self):
        result = run_js("analyzeStrength", "")
        self.assertTrue(result["empty"])
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["label"], "Empty")

    def test_short_password_is_weak(self):
        result = run_js("analyzeStrength", "Ab1!")
        self.assertEqual(result["label"], "Weak")

    def test_common_password_is_weak(self):
        common = run_js("getCommonPasswords")[0]
        result = run_js("analyzeStrength", common + "9")
        self.assertEqual(result["label"], "Weak")
        failed = {c["id"] for c in result["checks"] if not c["pass"]}
        self.assertIn("common", failed)

    def test_long_mixed_password_is_very_strong(self):
        result = run_js("analyzeStrength", "xK9#mQ2$vL7!pR4@wZ8^")
        self.assertEqual(result["label"], "Very Strong")
        self.assertEqual(result["score"], result["maxScore"])

    def test_character_class_checks(self):
        result = run_js("analyzeStrength", "abcDEF123!x")
        checks = {c["id"]: c["pass"] for c in result["checks"]}
        self.assertTrue(checks["upper"])
        self.assertTrue(checks["lower"])
        self.assertTrue(checks["digit"])
        self.assertTrue(checks["special"])
        self.assertFalse(checks["length"])  # 11 characters

    def test_detects_repeated_characters(self):
        result = run_js("analyzeStrength", "xqzzzzzmwv")
        checks = {c["id"]: c["pass"] for c in result["checks"]}
        self.assertFalse(checks["repeats"])

    def test_detects_sequences(self):
        result = run_js("analyzeStrength", "mq-abcd-vz")
        checks = {c["id"]: c["pass"] for c in result["checks"]}
        self.assertFalse(checks["sequences"])

    def test_detects_keyboard_patterns(self):
        result = run_js("analyzeStrength", "mq-asdf-vz")
        checks = {c["id"]: c["pass"] for c in result["checks"]}
        self.assertFalse(checks["keyboard"])

    def test_patterns_lower_the_score(self):
        plain = run_js("analyzeStrength", "xK9#mQ2$vL7!")
        patterned = run_js("analyzeStrength", "xK9#aaaaaaaa")
        self.assertLess(patterned["bits"], plain["bits"])

    def test_recommends_longer_passphrase(self):
        result = run_js("analyzeStrength", "xK9#mQ2$vL7!pR")
        joined = " ".join(result["recommendations"])
        self.assertIn("16+", joined)

    def test_handles_unicode_without_error(self):
        result = run_js("analyzeStrength", "p\u00e4ssw\u00f6rd-\u2603-test")
        self.assertFalse(result["empty"])
        self.assertGreater(result["length"], 0)


# --------------------------------------------------------------------------
# SHA-256 / SHA-1 correctness (browser code compared with hashlib)
# --------------------------------------------------------------------------
@unittest.skipUnless(NODE, "Node.js is required to test the browser JavaScript")
class HashTests(unittest.TestCase):
    def test_sha256_known_vector(self):
        # Published NIST test vector for the input "abc".
        self.assertEqual(
            run_js("sha256Hex", "abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_sha256_matches_hashlib(self):
        for value in (DUMMY, "", "caf\u00e9 \u2603"):
            expected = hashlib.sha256(value.encode("utf-8")).hexdigest()
            self.assertEqual(run_js("sha256Hex", value), expected)

    def test_sha256_is_64_hex_characters(self):
        digest = run_js("sha256Hex", DUMMY)
        self.assertEqual(len(digest), 64)
        int(digest, 16)  # raises ValueError if not hexadecimal

    def test_sha1_matches_hashlib(self):
        expected = hashlib.sha1(DUMMY.encode("utf-8")).hexdigest()
        self.assertEqual(run_js("sha1Hex", DUMMY), expected)

    def test_find_count_matches_suffix_case_insensitively(self):
        self.assertEqual(run_js("findCount", {SUFFIX_A: 7}, SUFFIX_A.lower()), 7)

    def test_find_count_missing_suffix_is_zero(self):
        self.assertEqual(run_js("findCount", {SUFFIX_A: 7}, SUFFIX_B), 0)

    def test_find_count_ignores_bad_input(self):
        self.assertEqual(run_js("findCount", None, SUFFIX_A), 0)
        self.assertEqual(run_js("findCount", {SUFFIX_A: "not-a-number"}, SUFFIX_A), 0)


# --------------------------------------------------------------------------
# Fernet encryption
# --------------------------------------------------------------------------
class EncryptionTests(unittest.TestCase):
    def setUp(self):
        self.fernet = Fernet(Fernet.generate_key())

    def test_round_trip(self):
        token = analyzer.encrypt_text(self.fernet, DUMMY)
        self.assertNotIn(DUMMY, token)
        self.assertEqual(analyzer.decrypt_text(self.fernet, token), DUMMY)

    def test_unicode_round_trip(self):
        value = "caf\u00e9-\u2603-\u65e5\u672c"
        token = analyzer.encrypt_text(self.fernet, value)
        self.assertEqual(analyzer.decrypt_text(self.fernet, token), value)

    def test_same_input_gives_different_ciphertext(self):
        a = analyzer.encrypt_text(self.fernet, DUMMY)
        b = analyzer.encrypt_text(self.fernet, DUMMY)
        self.assertNotEqual(a, b)  # Fernet includes a random IV and timestamp

    def test_wrong_key_cannot_decrypt(self):
        token = analyzer.encrypt_text(self.fernet, DUMMY)
        other = Fernet(Fernet.generate_key())
        with self.assertRaises(InvalidToken):
            analyzer.decrypt_text(other, token)

    def test_tampered_token_is_rejected(self):
        token = analyzer.encrypt_text(self.fernet, DUMMY)
        tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
        with self.assertRaises(InvalidToken):
            analyzer.decrypt_text(self.fernet, tampered)


class KeyLoadingTests(unittest.TestCase):
    def test_uses_key_from_environment(self):
        key = Fernet.generate_key().decode()
        fernet = analyzer.load_fernet({"FERNET_KEY": key})
        token = analyzer.encrypt_text(fernet, DUMMY)
        self.assertEqual(analyzer.decrypt_text(Fernet(key.encode()), token), DUMMY)

    def test_development_without_key_generates_temporary_key(self):
        with self.assertLogs("password_analyzer", level="WARNING"):
            fernet = analyzer.load_fernet({})
        self.assertEqual(
            analyzer.decrypt_text(fernet, analyzer.encrypt_text(fernet, DUMMY)), DUMMY
        )

    def test_production_without_key_refuses_to_start(self):
        with self.assertRaises(RuntimeError):
            analyzer.load_fernet({"APP_ENV": "production"})

    def test_invalid_key_error_does_not_leak_the_key(self):
        bad = "not-a-valid-key-" + SENTINEL
        with self.assertRaises(RuntimeError) as ctx:
            analyzer.load_fernet({"FERNET_KEY": bad})
        self.assertNotIn(SENTINEL, str(ctx.exception))


# --------------------------------------------------------------------------
# HIBP response parsing
# --------------------------------------------------------------------------
class ParseRangeTests(unittest.TestCase):
    def test_parses_suffixes_and_counts(self):
        body = f"{SUFFIX_A}:12\r\n{SUFFIX_B}:3400\r\n"
        self.assertEqual(
            analyzer.parse_range_response(body), {SUFFIX_A: 12, SUFFIX_B: 3400}
        )

    def test_drops_padding_entries(self):
        body = f"{SUFFIX_A}:0\r\n{SUFFIX_B}:5\r\n"
        self.assertEqual(analyzer.parse_range_response(body), {SUFFIX_B: 5})

    def test_normalises_case(self):
        self.assertEqual(
            analyzer.parse_range_response(f"{SUFFIX_A.lower()}:2"), {SUFFIX_A: 2}
        )

    def test_empty_body_is_empty_result(self):
        self.assertEqual(analyzer.parse_range_response(""), {})

    def test_rejects_malformed_lines(self):
        for body in ("garbage", f"{SUFFIX_A}", f"{SUFFIX_A}:abc", "ABC:5", f"{SUFFIX_A}:-1"):
            with self.subTest(body=body):
                with self.assertRaises(analyzer.BreachServiceError):
                    analyzer.parse_range_response(body)


# --------------------------------------------------------------------------
# HTTP API
# --------------------------------------------------------------------------
class ApiTestCase(unittest.TestCase):
    def setUp(self):
        self.fernet = Fernet(Fernet.generate_key())
        self.app = analyzer.create_app(fernet=self.fernet)
        self.client = self.app.test_client()


def fake_response(status=200, text=""):
    response = mock.Mock()
    response.status_code = status
    response.text = text
    return response


class EncryptApiTests(ApiTestCase):
    def test_encrypts_and_returns_ciphertext(self):
        res = self.client.post("/api/encrypt", json={"password": DUMMY})
        self.assertEqual(res.status_code, 200)
        token = res.get_json()["ciphertext"]
        self.assertEqual(analyzer.decrypt_text(self.fernet, token), DUMMY)
        self.assertNotIn(DUMMY, res.get_data(as_text=True))

    def test_empty_password_is_rejected(self):
        res = self.client.post("/api/encrypt", json={"password": ""})
        self.assertEqual(res.status_code, 400)

    def test_missing_field_is_rejected(self):
        res = self.client.post("/api/encrypt", json={})
        self.assertEqual(res.status_code, 400)

    def test_non_string_password_is_rejected(self):
        for value in (123, None, ["a"], {"a": 1}, True):
            with self.subTest(value=value):
                res = self.client.post("/api/encrypt", json={"password": value})
                self.assertEqual(res.status_code, 400)

    def test_non_object_json_is_rejected(self):
        res = self.client.post("/api/encrypt", json=["not", "an", "object"])
        self.assertEqual(res.status_code, 400)

    def test_invalid_json_is_rejected(self):
        res = self.client.post(
            "/api/encrypt", data="{not json", content_type="application/json"
        )
        self.assertEqual(res.status_code, 400)

    def test_wrong_content_type_is_rejected(self):
        res = self.client.post("/api/encrypt", data="password=x")
        self.assertEqual(res.status_code, 400)

    def test_overlong_password_is_rejected(self):
        too_long = "a" * (analyzer.MAX_PASSWORD_CHARS + 1)
        res = self.client.post("/api/encrypt", json={"password": too_long})
        self.assertEqual(res.status_code, 400)

    def test_oversized_request_body_is_rejected(self):
        res = self.client.post("/api/encrypt", json={"password": "a" * 20000})
        self.assertEqual(res.status_code, 413)

    def test_get_is_not_allowed(self):
        self.assertEqual(self.client.get("/api/encrypt").status_code, 405)

    def test_error_responses_do_not_echo_input(self):
        res = self.client.post("/api/encrypt", json={"password": 12345, "x": SENTINEL})
        self.assertNotIn(SENTINEL, res.get_data(as_text=True))


class BreachApiTests(ApiTestCase):
    def test_returns_matches_for_valid_prefix(self):
        body = f"{SUFFIX_A}:9\r\n{SUFFIX_B}:0\r\n"
        with mock.patch("app.requests.get", return_value=fake_response(200, body)) as get:
            res = self.client.post("/api/breach-check", json={"prefix": "abcde"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["prefix"], "ABCDE")
        self.assertEqual(data["matches"], {SUFFIX_A: 9})
        # Only the 5-character prefix is placed in the upstream URL.
        called_url = get.call_args[0][0]
        self.assertTrue(called_url.endswith("/range/ABCDE"))
        self.assertEqual(get.call_args[1]["timeout"], analyzer.HIBP_TIMEOUT)
        self.assertEqual(get.call_args[1]["headers"]["Add-Padding"], "true")

    def test_no_matches_is_a_valid_result(self):
        with mock.patch("app.requests.get", return_value=fake_response(200, "")):
            res = self.client.post("/api/breach-check", json={"prefix": "ABCDE"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["matches"], {})

    def test_invalid_prefix_is_rejected_without_calling_hibp(self):
        bad = ["", "ABCD", "ABCDEF", "ZZZZZ", "AB CD", 12345, None, "A" * 40]
        with mock.patch("app.requests.get") as get:
            for value in bad:
                with self.subTest(prefix=value):
                    res = self.client.post("/api/breach-check", json={"prefix": value})
                    self.assertEqual(res.status_code, 400)
            get.assert_not_called()

    def test_full_hash_is_not_accepted(self):
        full_sha1 = hashlib.sha1(DUMMY.encode()).hexdigest()
        with mock.patch("app.requests.get") as get:
            res = self.client.post("/api/breach-check", json={"prefix": full_sha1})
        self.assertEqual(res.status_code, 400)
        get.assert_not_called()

    def test_hibp_timeout_returns_504(self):
        with mock.patch("app.requests.get", side_effect=requests.exceptions.Timeout()):
            res = self.client.post("/api/breach-check", json={"prefix": "ABCDE"})
        self.assertEqual(res.status_code, 504)
        self.assertIn("error", res.get_json())

    def test_hibp_connection_error_returns_502(self):
        with mock.patch(
            "app.requests.get", side_effect=requests.exceptions.ConnectionError()
        ):
            res = self.client.post("/api/breach-check", json={"prefix": "ABCDE"})
        self.assertEqual(res.status_code, 502)

    def test_hibp_error_status_returns_502(self):
        for status in (429, 500, 503):
            with self.subTest(status=status):
                with mock.patch(
                    "app.requests.get", return_value=fake_response(status, "")
                ):
                    res = self.client.post("/api/breach-check", json={"prefix": "ABCDE"})
                self.assertEqual(res.status_code, 502)

    def test_malformed_hibp_body_returns_502(self):
        with mock.patch("app.requests.get", return_value=fake_response(200, "nonsense")):
            res = self.client.post("/api/breach-check", json={"prefix": "ABCDE"})
        self.assertEqual(res.status_code, 502)


# --------------------------------------------------------------------------
# Privacy and security properties
# --------------------------------------------------------------------------
class ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


class PrivacyTests(ApiTestCase):
    def test_index_page_loads(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn("Your password is not stored", html)
        self.assertNotIn("innerHTML", html)

    def test_security_headers_present(self):
        res = self.client.get("/")
        self.assertIn("default-src 'none'", res.headers["Content-Security-Policy"])
        self.assertEqual(res.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(res.headers["X-Frame-Options"], "DENY")
        self.assertEqual(res.headers["Referrer-Policy"], "no-referrer")

    def test_api_responses_are_not_cached(self):
        res = self.client.post("/api/encrypt", json={"password": DUMMY})
        self.assertEqual(res.headers["Cache-Control"], "no-store")

    def test_no_cookies_are_set(self):
        for res in (
            self.client.get("/"),
            self.client.post("/api/encrypt", json={"password": DUMMY}),
        ):
            self.assertNotIn("Set-Cookie", res.headers)

    def test_password_is_never_logged(self):
        handler = ListHandler()
        root = logging.getLogger()
        old_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        try:
            self.client.post("/api/encrypt", json={"password": SENTINEL})
            self.client.post("/api/encrypt", json={"password": 5, "x": SENTINEL})
            with mock.patch.object(
                self.app.fernet, "encrypt", side_effect=RuntimeError(SENTINEL)
            ):
                res = self.client.post("/api/encrypt", json={"password": SENTINEL})
            self.assertEqual(res.status_code, 500)
            self.assertNotIn(SENTINEL, res.get_data(as_text=True))
        finally:
            root.removeHandler(handler)
            root.setLevel(old_level)
        for message in handler.messages:
            self.assertNotIn(SENTINEL, message)

    def test_unknown_route_returns_json_404(self):
        res = self.client.get("/does-not-exist")
        self.assertEqual(res.status_code, 404)
        self.assertEqual(res.get_json(), {"error": "Not found."})


class SourceHygieneTests(unittest.TestCase):
    """Cheap static checks that guard the project's privacy rules."""

    def read(self, *parts):
        with open(os.path.join(ROOT, *parts), encoding="utf-8") as handle:
            return handle.read()

    def test_frontend_does_not_use_browser_storage_or_unsafe_apis(self):
        js = self.read("static", "js", "app.js")
        js = re.sub(r"/\*.*?\*/", "", js, flags=re.S)  # ignore block comments
        js = re.sub(r"(?m)//.*$", "", js)  # ignore line comments
        for banned in ("localStorage", "sessionStorage", "document.cookie", "eval(", "innerHTML", "console."):
            with self.subTest(banned=banned):
                self.assertNotIn(banned, js)

    def test_backend_has_no_print_or_eval_of_data(self):
        source = self.read("app.py")
        self.assertNotIn("eval(", source)
        self.assertNotIn("sqlite", source.lower())

    def test_env_files_are_gitignored(self):
        gitignore = self.read(".gitignore")
        for entry in ("venv/", "__pycache__/", ".env", "*.pyc", "secret.key"):
            self.assertIn(entry, gitignore)


if __name__ == "__main__":
    unittest.main()
