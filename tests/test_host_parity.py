"""v0.16: redirect instead of a needless card, and JSON-safe output redaction."""
import json
import unittest

import action_intent as ai
import core

H = "node-a"


class RedirectTests(unittest.TestCase):
    def test_read_only_scripts_get_the_card_free_route(self):
        self.assertEqual(ai.readonly_route(H, "df -h /data", False), {"tool": "readonly_exec_command", "host": H, "command": "df -h /data", "elevate": False})
        # `sudo <read-only command>` is the same command elevated.
        self.assertEqual(ai.readonly_route(H, "sudo journalctl -u ssh -n 5", False)["elevate"], True)
        with self.assertRaisesRegex(ValueError, r"readonly_exec_command\(host=\"node-a\", command=\"id\", elevate=true\).*no approval card"):
            ai.refuse_fixed_diagnostic(H, "sudo id", False)

    def test_free_shell_stays_available_whatever_words_it_contains(self):
        for script in ("sudo systemctl restart app", "sudo -u app id", "docker restart app", "echo x > /tmp/f",
                       "id\nwhoami", "sudo", "apt-get update && apt-get -y upgrade"):
            self.assertIsNone(ai.readonly_route(H, script, False), script)
            ai.refuse_fixed_diagnostic(H, script, False)  # no exception: the card route stays
        self.assertIsNone(ai.readonly_route(H, "df -h", False, timeout=600))  # longer than the profile allows
        ai.refuse_fixed_diagnostic(H, "df -h /data", False, "wf", "step")  # workflow steps keep their ledger action

    def test_redirect_only_when_bash_reads_the_same_words_with_the_same_rights(self):
        same = {"ls -la /var/log/*.log": False,           # glob stays unquoted, expands in both
                "grep \"Accepted publickey\" /var/log/auth.log": False,  # quote style differs, same words
                "journalctl -u ssh -n 50 | tail -n 5": False,
                "sudo journalctl -u ssh -n 5": False}     # one command under sudo = that command elevated
        for script in same:
            self.assertIsNotNone(ai.readonly_route(H, script, False), script)
        # Elevated pipelines: sudo_exec runs the whole line as root, so does elevate=true.
        self.assertEqual(ai.readonly_route(H, "journalctl -n 50 | tail -n 5", True)["elevate"], True)
        differ = ("ls '/var/log/*.log'",                  # quoted glob would expand in the profile
                  "ls ~'/x'", "ls {a,b}",                 # brace expansion would be lost
                  "ls a\"b c\"d",                         # mixed quoting this check does not follow
                  "sudo journalctl -n 50 | tail -n 5")    # sudo covers only the first stage in bash
        for script in differ:
            self.assertIsNone(ai.readonly_route(H, script, False), script)
        self.assertEqual(ai.readonly_route(H, "df -h", False, timeout=30), {"tool": "readonly_exec_command", "host": H, "command": "df -h", "elevate": False})


class RedactOutputTests(unittest.TestCase):
    def test_secret_inside_one_json_field_does_not_break_the_document(self):
        key = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nabc\n-----END " + "OPENSSH PRIVATE KEY-----"
        doc = json.dumps({"exited": 1, "exitcode": 0, "out-data": "a pass" + "word=synthetic-1\nkeep me\n" + key + "\ntail",
                          "env": ["DB_PASS" + "WORD=synthetic-2"], "api_key": "synthetic-3"})
        out = json.loads(core.redact_output(doc))
        self.assertEqual(out["exited"], 1)
        self.assertIn("keep me", out["out-data"])
        self.assertIn("tail", out["out-data"])
        text = json.dumps(out)
        for secret in ("synthetic-1", "synthetic-2", "synthetic-3", "abc"):
            self.assertNotIn(secret, text)

    def test_unchanged_json_keeps_its_bytes_and_text_stays_text(self):
        pretty = json.dumps({"a": [1, 2]}, indent=4)
        self.assertEqual(core.redact_output(pretty), pretty)
        self.assertEqual(core.redact_output('{"a":1}\n{"token":"t"}').split("\n")[0], '{"a":1}')
        self.assertNotIn("synthetic", core.redact("git clone https://bob:synthetic@example.com/r --pass" + "word synthetic"))
        self.assertIn("example.com/r", core.redact("git clone https://bob:synthetic@example.com/r"))


if __name__ == "__main__":
    unittest.main()


class HostGateTests(unittest.TestCase):
    def test_no_tool_gates_a_host_on_configuration_alone(self):
        # Review 2026-12-20 found prepare_update still raising on `host not in core.HOSTS`. Every host gate uses
        # core.managed_host (AGENTS.md); a configuration-only test on the same line as a refusal is a parity bug.
        import pathlib
        import re
        gate = re.compile(r"not in (core\.)?HOSTS\b.*raise")
        root = pathlib.Path(__file__).resolve().parent.parent
        found = [f"{p.name}:{n}" for p in sorted(root.glob("*.py"))
                 for n, line in enumerate(p.read_text().splitlines(), 1)
                 if gate.search(line) and "managed_host" not in line and "onboarded_entry" not in line]
        self.assertEqual(found, [])
