"""Daily reports must still work when DSM omits optional columns."""
import contextlib
import copy
import io
import json
import unittest
from unittest.mock import patch

import _env  # noqa: F401
from fakenas import LOAD_INFO_FIELD, FakeNas, FakeSession, ok
from nas import cli


class PartialNas(FakeNas):
    def __init__(self):
        super().__init__()
        self.storage = copy.deepcopy(LOAD_INFO_FIELD)

    def handle(self, api, method, p):
        if (api, method) == ("SYNO.Storage.CGI.Storage", "load_info"):
            return ok(self.storage)
        if api == "SYNO.Core.User":
            return ok({"users": [{"name": "ops"}]})
        return super().handle(api, method, p)


class ReportChecks(unittest.TestCase):
    def test_missing_columns(self):
        nas = PartialNas()
        storage = nas.storage
        for disk in storage["disks"]:
            disk.pop("smart_status")
            disk["temp"] = None
        for volume in storage["volumes"]:
            volume["status"] = None
        for pool in storage["storagePools"]:
            pool["status"] = None
        nas.st["extra_pkgs"] = [{"id": "Example"}]
        session = FakeSession(nas)
        session.close = lambda: None
        for cmd, key, field, marker in [
                ("health", "disks", "smart", "SMART -"),
                ("volume list", "volumes", "status", "atime -"),
                ("net", "interfaces", "status", "eth0"),
                ("inventory", "users", "expired", "ops"),
                ("pkg list", "packages", "status", "Example")]:
            with self.subTest(cmd=cmd), patch.object(cli, "open_session", return_value=session):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertIn(cli.main(cmd.split()), (0, 1))
                self.assertIn(marker, out.getvalue())
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertIn(cli.main(["--json"] + cmd.split()), (0, 1))
                self.assertIsNone(json.loads(output.getvalue())[key][-1][field])


if __name__ == "__main__":
    unittest.main()
