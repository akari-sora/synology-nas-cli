"""File Station searches release all started tasks, including on partial failure."""
import io
import json
import unittest
from unittest.mock import Mock, patch

import _env  # noqa: F401
from fakenas import FakeNas, FakeSession, err, ok
from nas import cli, commands
from nas.backends import PasswordBackend, Session
from nas.errors import NasError


class SearchNas(FakeNas):
    def __init__(self):
        super().__init__()
        self.started = []
        self.cleanup = []
        self.fail_clean = False
        self.polls = 0

    def handle(self, api, method, p):
        if api != "SYNO.FileStation.Search":
            return super().handle(api, method, p)
        if method == "start":
            if p["pattern"] == "invalid":
                return err(400)
            self.started.append(p["pattern"])
            return ok({"taskid": str(len(self.started))})
        if method == "list":
            self.polls += 1
            return ok({"finished": True, "total": 1, "files": [{"path": "/photos/a.jpg"}]})
        self.cleanup.append((method, json.loads(p["taskid"])))
        if method == "clean" and self.fail_clean:
            raise NasError("connection lost")
        return ok(None)


class SearchChecks(unittest.TestCase):
    def setUp(self):
        self.nas = SearchNas()

    def scan(self, pattern):
        args = cli.parse_args(["ransom-scan", "--pattern", pattern])
        return commands.ransom_scan(FakeSession(self.nas), args)

    def test_partial_start(self):
        with self.assertRaisesRegex(NasError, "400"):
            self.scan("*.jpg,invalid")
        self.assertEqual(self.nas.cleanup, [("stop", "1"), ("clean", "1")])

    def test_blank_patterns_do_not_search(self):
        with self.assertRaisesRegex(NasError, "--pattern"):
            self.scan(" , , ")
        self.assertEqual(self.nas.sent, [])

    def test_search_and_cleanup_both_fail(self):
        self.nas.fail_clean = True
        with patch("sys.stderr", new_callable=io.StringIO) as stderr, self.assertRaisesRegex(NasError, "400") as error:
            self.scan("*.jpg,invalid")
        self.assertIn("connection lost", str(error.exception) + stderr.getvalue())
        self.assertEqual(self.nas.cleanup, [("stop", "1"), ("clean", "1")])

    def test_cleanup_alone_fails(self):
        self.nas.fail_clean = True
        with self.assertRaisesRegex(NasError, "connection lost"):
            self.scan("*.jpg")

    def test_rejected_renewal_during_cleanup_keeps_login_exit_code(self):
        for code, expected in ((407, 5), (403, 4)):
            with self.subTest(code=code):
                backend = PasswordBackend([], creds=Mock(), use_cache=False)
                backend.origin = "https://nas.example"
                backend.creds.otp.return_value = None
                backend._info = {api: {"path": "entry.cgi", "maxVersion": 6} for api in
                                 ("SYNO.API.Auth", "SYNO.FileStation.List", "SYNO.FileStation.Search")}
                backend.session_kind, backend._sid = "login", "test"
                methods = []

                def http(path, fields, timeout=60):
                    method = fields["method"]
                    methods.append(method)
                    if method == "list_share":
                        return {"success": True, "data": {"shares": []}}
                    if method == "start":
                        return {"success": True, "data": {"taskid": "1"}}
                    if method == "stop":
                        return {"success": True}
                    error = {"list": 400, "clean": 119, "login": code}[method]
                    return {"success": False, "error": {"code": error}}

                backend._http = http
                with patch.object(cli, "open_session", return_value=Session(backend)), \
                        patch("sys.stderr", new_callable=io.StringIO) as stderr:
                    rc = cli.main(["ransom-scan", "--pattern", "*.jpg"])
                self.assertEqual(methods, ["list_share", "start", "list", "stop", "clean", "login"])
                self.assertIn("code 400", stderr.getvalue())
                self.assertIn(f"code {code}", stderr.getvalue())
                self.assertEqual(rc, expected)

    def test_duplicate_pattern(self):
        with patch.object(commands.time, "sleep", side_effect=AssertionError("unexpected wait")):
            _, data = self.scan("*.jpg, *.jpg")
        self.assertEqual(self.nas.started, ["*.jpg"])
        self.assertEqual(self.nas.polls, 1)
        self.assertEqual(data["search_total"], 1)
        self.assertEqual(self.nas.cleanup, [("stop", "1"), ("clean", "1")])


if __name__ == "__main__":
    unittest.main()
