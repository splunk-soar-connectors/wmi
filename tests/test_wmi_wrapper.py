# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import importlib
import os
import sys
import types
import unittest
from unittest.mock import patch


class WmiAuthenticationFileTest(unittest.TestCase):
    def test_query_keeps_credentials_out_of_wmic_arguments(self):
        captured = {}

        def fake_wmic(*arguments):
            captured["arguments"] = arguments
            auth_argument = next(
                argument for argument in arguments if argument.startswith("--authentication-file=")
            )
            captured["path"] = auth_argument.split("=", maxsplit=1)[1]
            with open(captured["path"], encoding="utf-8") as auth_file:
                captured["contents"] = auth_file.read()
            captured["mode"] = os.stat(captured["path"]).st_mode & 0o777
            return "CLASS: Win32_ComputerSystem\nName\x01Caption\nserver\x01Windows\n"

        with patch.dict(sys.modules, {"sh": types.SimpleNamespace(wmic=fake_wmic)}):
            sys.modules.pop("wmi_client_wrapper.wmi_wrapper", None)
            wrapper_module = importlib.import_module("wmi_client_wrapper.wmi_wrapper")

        password = "sensitive-password"  # pragma: allowlist secret
        wrapper = wrapper_module.WmiClientWrapper(
            username="domain\\administrator", password=password, host="server"
        )
        self.assertEqual(
            wrapper.query("Win32_ComputerSystem"), [{"Name": "server", "Caption": "Windows"}]
        )

        self.assertNotIn(password, captured["arguments"])
        self.assertEqual(
            captured["contents"], f"username = domain\\administrator\npassword = {password}\n"
        )
        self.assertEqual(captured["mode"], 0o600)
        self.assertFalse(os.path.exists(captured["path"]))


if __name__ == "__main__":
    unittest.main()
