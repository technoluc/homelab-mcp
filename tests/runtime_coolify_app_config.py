"""Coolify application env/redeploy: all Coolify interactions mocked."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import coolify_app_config as c


APP = "ybahownqb0cx5h3l8aphgslt"
SERVER = c.COOLIFY_SERVERS["paas-1"]


def row(key, value=None, hidden=False, matches=None, uuid=None):
    e = {"key": key, "uuid": uuid or ("env" + key.lower().replace("_", "")).ljust(10, "x"),
         "flags": {"literal": True, "multiline": False, "shown_once": False, "buildtime": False, "runtime": True},
         "empty": value == "", "value": None if hidden else value, "value_hidden": hidden}
    if matches is not None:
        e["matches_requested"] = matches
    return e


def app(env, domains=("https://mcp-dev.example.invalid",), other="o" * 64, digest="d" * 64):
    return {"uuid": APP, "name": "homelab-mcp-dev", "build_pack": "dockercompose",
            "git_branch": "claude/x", "status": "running:unknown", "server_uuid": SERVER,
            "server": "paas-1", "domains": list(domains), "preview_count": 0,
            "env": env, "env_digest": digest, "other_digest": other}


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.enterContext(patch.object(core, "DATA", Path(folder.name)))
        self.enterContext(patch.dict(os.environ, {"PUBLIC_URL": "https://other.example.invalid"}))
        self.observe = self.enterContext(patch.object(c, "observe"))
        self.api = self.enterContext(patch.object(c.provision, "request"))
        self.api.return_value = {"uuid": APP}
        self.status = self.enterContext(patch.object(c.deployments, "deployment_status"))
        self.enterContext(patch.object(c.time, "sleep"))

    def approve(self, card):
        nonce = core.issue_card(card)
        self.assertEqual(core.ui_decide(card["id"], nonce, "approve")["state"], "queued")
        self.assertTrue(core.worker_once())
        return core.job_status(card["id"])


class ReadTests(Base):
    def test_overview_hides_values_and_reports_host(self):
        self.observe.return_value = app([row("TZ", "Europe/Amsterdam"), row("DB_PASSWORD", hidden=True)])
        view = c.env_overview(APP)
        self.assertEqual(view["host"], "paas-1")
        self.assertEqual(view["hidden_count"], 1)
        self.assertNotIn("env_digest", view)
        self.assertNotIn("uuid", view["env"][0])
        self.assertFalse(view["self_app"])

    def test_self_check_for_own_app(self):
        with patch.dict(os.environ, {"PUBLIC_URL": "https://mcp-dev.example.invalid"}):
            self.observe.return_value = app([row("PUBLIC_URL", "https://mcp-dev.example.invalid")])
            view = c.env_overview(APP)
        self.assertTrue(view["self_app"])
        self.assertTrue(view["public_url_matches_domain"])
        self.assertIn("redeploy_note", view)

    def test_projection_never_emits_values_for_secret_names(self):
        self.assertIn("$show ? $v : null", c.PROJECTION)
        self.assertIn("PASSWORD|PASSWD|SECRET|TOKEN|KEY", c.PROJECTION)

    def test_projection_hides_arcane_infra_ids(self):
        import re
        m = re.search(r"\$infra_ids = '/(.+?)/';", c.PROJECTION)
        self.assertIsNotNone(m)
        self.assertIn("!preg_match($infra_ids, $k)", c.PROJECTION)
        rx = re.compile(m.group(1))
        for k in ("ARCANE_AGENT_ID", "ARCANE_AGENT_NODE_A", "ARCANE_INVENTORY_ADDRESS"):
            self.assertTrue(rx.search(k), k)
        for k in ("ARCANE_URL", "ARCANE_INVENTORY_ADDRESS_X", "TZ"):
            self.assertFalse(rx.search(k), k)


class PrepareTests(Base):
    def test_refuses_secret_protected_and_bad_values(self):
        self.observe.return_value = app([])
        for kwargs in ({"set_env": {"API_TOKEN": "x"}}, {"set_env": {"SERVICE_FQDN_APP": "x"}},
                       {"set_env": {"TZ": "line\nbreak"}}, {"set_env": {"bad-key": "x"}},
                       {"unset": ["COOLIFY_URL"]}, {}, {"set_env": {"A": "1"}, "unset": ["A"]}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                c.prepare(APP, **kwargs)
        self.api.assert_not_called()

    def test_non_secret_switches_with_a_secret_word_in_their_name(self):
        # 0.16.6 deploy: HOMELAB_SECRET_SINKS=host_credstore was refused as "looks secret". Only the fixed
        # vocabulary passes; anything else under such a name stays refused.
        for key, ok, bad in (("HOMELAB_SECRET_SINKS", "host_credstore", "hunter2"),
                             ("CLOUDFLARE_API_TOKEN_SOURCE", "env", "abc123"),
                             ("ARCANE_INVENTORY_SECRET_SOURCE", "file", "x" * 40)):
            self.assertTrue(c.non_secret_switch(key, ok), key)
            self.assertFalse(c.non_secret_switch(key, bad), key)
        self.assertTrue(c.non_secret_switch("HOMELAB_SECRET_SINKS", ""))
        self.assertFalse(c.non_secret_switch("CLOUDFLARE_API_TOKEN", "env"))
        self.observe.return_value = app([])
        with self.assertRaisesRegex(ValueError, "looks secret"):
            c.prepare(APP, set_env={"HOMELAB_SECRET_SINKS": "s3cr3t-value"})

    def test_unset_missing_and_noop_refused(self):
        self.observe.return_value = app([row("TZ", "UTC", matches=True)])
        with self.assertRaises(ValueError):
            c.prepare(APP, unset=["MISSING"])
        with self.assertRaises(ValueError):
            c.prepare(APP, set_env={"TZ": "UTC"})

    def test_api_read_failure_refuses_before_card(self):
        self.observe.return_value = app([row("TZ", "UTC", matches=False)])
        self.api.side_effect = c.provision.ApiError(403)
        with self.assertRaises(ValueError):
            c.prepare(APP, set_env={"TZ": "Europe/Amsterdam"})
        with core.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM actions").fetchone()[0], 0)

    def test_own_app_guards(self):
        with patch.dict(os.environ, {"PUBLIC_URL": "https://mcp-dev.example.invalid"}):
            self.observe.return_value = app([row("PUBLIC_URL", "https://mcp-dev.example.invalid", matches=False)])
            with self.assertRaises(ValueError):
                c.prepare(APP, set_env={"PUBLIC_URL": "https://elsewhere.example.invalid"})
            with self.assertRaises(ValueError):
                c.prepare(APP, unset=["PUBLIC_URL"])
            with self.assertRaises(ValueError):
                c.prepare(APP, set_env={"DATA_DIR": "/tmp"})

    def test_card_shows_hidden_old_value_and_no_digest(self):
        self.observe.return_value = app([row("LOG_LEVEL", hidden=True, matches=False)])
        card = c.prepare(APP, set_env={"LOG_LEVEL": "debug"})
        self.assertIn("(bestaand, waarde verborgen) -> debug", card["script"])
        self.assertNotIn("d" * 64, card["script"])
        self.assertEqual(card["operation"], "configure")
        self.assertEqual(core.risk_for(card), "change / Coolify application environment")

    def test_second_card_for_same_app_blocked(self):
        self.observe.return_value = app([row("TZ", "UTC", matches=False)])
        c.prepare(APP, set_env={"TZ": "Europe/Amsterdam"})
        with self.assertRaises(ValueError):
            c.prepare(APP, set_env={"TZ": "Europe/Amsterdam"})


class ExecuteTests(Base):
    def test_no_write_before_approval_and_reject(self):
        self.observe.return_value = app([row("TZ", "UTC", matches=False)])
        card = c.prepare(APP, set_env={"TZ": "Europe/Amsterdam"})
        self.assertEqual([x.args[0] for x in self.api.call_args_list], ["GET"])
        nonce = core.issue_card(card)
        self.assertEqual(core.ui_decide(card["id"], nonce, "reject")["state"], "rejected")
        self.assertFalse(core.worker_once())
        self.assertEqual([x.args[0] for x in self.api.call_args_list], ["GET"])

    def test_set_and_unset_verified_without_redeploy(self):
        before = app([row("TZ", "UTC", matches=False), row("OLD_FLAG", "1", matches=False)])
        after = app([row("TZ", "Europe/Amsterdam", matches=True)])
        self.observe.side_effect = [before, before, after]
        card = c.prepare(APP, set_env={"TZ": "Europe/Amsterdam"}, unset=["OLD_FLAG"])
        result = self.approve(card)
        self.assertEqual(result["state"], "succeeded", result)
        self.assertEqual(result["result"]["outcome"], "configured_verified")
        methods = [(x.args[0], x.args[1]) for x in self.api.call_args_list]
        self.assertIn(("PATCH", "/applications/" + APP + "/envs/bulk"), methods)
        self.assertIn(("DELETE", "/applications/" + APP + "/envs/" + before["env"][1]["uuid"]), methods)
        bulk = [x for x in self.api.call_args_list if x.args[0] == "PATCH"][0].args[2]
        self.assertEqual(bulk, {"data": [{"key": "TZ", "value": "Europe/Amsterdam"}]})
        self.assertNotIn("Europe/Amsterdam", json.dumps(result["result"]["verification"]))

    def test_new_key_created_literal(self):
        before = app([])
        after = app([row("FEATURE_X", "on", matches=True)])
        self.observe.side_effect = [before, before, after]
        result = self.approve(c.prepare(APP, set_env={"FEATURE_X": "on"}))
        self.assertEqual(result["result"]["outcome"], "configured_verified")
        bulk = [x for x in self.api.call_args_list if x.args[0] == "PATCH"][0].args[2]
        self.assertEqual(bulk["data"][0], {"key": "FEATURE_X", "value": "on", "is_literal": True, "is_preview": False})

    def test_changed_scope_blocks_write(self):
        before = app([row("TZ", "UTC", matches=False)])
        self.observe.side_effect = [before, app([row("TZ", "UTC", matches=False)], other="x" * 64)]
        result = self.approve(c.prepare(APP, set_env={"TZ": "Europe/Amsterdam"}))
        self.assertEqual(result["result"]["outcome"], "blocked_scope_changed")
        self.assertEqual([x.args[0] for x in self.api.call_args_list], ["GET", "GET"])

    def test_unverified_save_is_partial(self):
        before = app([row("TZ", "UTC", matches=False)])
        self.observe.side_effect = [before, before, app([row("TZ", "UTC", matches=False)])]
        result = self.approve(c.prepare(APP, set_env={"TZ": "Europe/Amsterdam"}))
        self.assertEqual(result["result"]["outcome"], "configured_partial")

    def test_redeploy_followed_and_verified(self):
        before = app([row("TZ", "UTC", matches=False)])
        after = app([row("TZ", "Europe/Amsterdam", matches=True)])
        self.observe.side_effect = [before, before, after, after]
        self.api.side_effect = [{"uuid": APP}, {"uuid": APP}, [], {"deployment_uuid": "deploy12345"}]
        self.status.side_effect = [{"deployment_state": "running"}, {"deployment_state": "succeeded"}]
        card = c.prepare(APP, set_env={"TZ": "Europe/Amsterdam"}, redeploy=True)
        self.assertEqual(core.risk_for(card), "disruptive / Coolify environment change and application redeploy")
        result = self.approve(card)
        self.assertEqual(result["result"]["outcome"], "deployed_verified", result)
        self.assertEqual(self.api.call_args_list[-1].args[:2], ("POST", "/applications/" + APP + "/start?force=false"))

    def test_failed_deployment_reported(self):
        before = app([])
        self.observe.side_effect = [before, before, before]
        self.api.side_effect = [{"uuid": APP}, {"uuid": APP}, {"deployment_uuid": "deploy12345"}]
        self.status.return_value = {"deployment_state": "failed"}
        result = self.approve(c.prepare(APP, redeploy=True))
        self.assertEqual(result["result"]["outcome"], "deployment_failed")

    def test_own_app_redeploy_reports_queued(self):
        with patch.dict(os.environ, {"PUBLIC_URL": "https://mcp-dev.example.invalid"}):
            before = app([])
            self.observe.side_effect = [before, before, before]
            self.api.side_effect = [{"uuid": APP}, {"uuid": APP}, {"deployment_uuid": "deploy12345"}]
            card = c.prepare(APP, redeploy=True)
            self.assertTrue(card["self_app"])
            self.assertIn("herstart de MCP-server zelf", card["impact"])
            result = self.approve(card)
        self.assertEqual(result["result"]["outcome"], "redeploy_queued_self")
        self.status.assert_not_called()

    def test_failed_action_does_not_block_new_card(self):
        before = app([row("OLD_FLAG", "ok", matches=False, uuid="envoldflag1")])
        self.observe.side_effect = [before, before]
        self.api.side_effect = [{"uuid": APP}, {"uuid": APP}, c.provision.ApiError(403)]
        first = self.approve(c.prepare(APP, unset=["OLD_FLAG"]))
        self.assertEqual(first["result"]["outcome"], "write_refused")
        self.assertIn("'delete' permission", first["result"]["output"])
        after = app([])
        self.observe.side_effect = [before, before, after]
        self.api.side_effect = [{"uuid": APP}, {"uuid": APP}, {"message": "deleted"}]
        card = c.prepare(APP, unset=["OLD_FLAG"])
        self.assertIn("Eerdere actie " + first["id"] + " eindigde als write_refused", card["script"])
        second = self.approve(card)
        self.assertEqual(second["result"]["outcome"], "configured_verified", second)
        self.assertEqual(self.api.call_args_list[-1].args[:2], ("DELETE", "/applications/" + APP + "/envs/envoldflag1"))

    def test_api_refusal_reported_without_retry(self):
        before = app([row("TZ", "UTC", matches=False)])
        self.observe.side_effect = [before, before]
        self.api.side_effect = [{"uuid": APP}, {"uuid": APP}, c.provision.ApiError(403)]
        result = self.approve(c.prepare(APP, set_env={"TZ": "Europe/Amsterdam"}))
        self.assertEqual(result["result"]["outcome"], "write_refused")
        self.assertEqual(self.api.call_count, 3)


if __name__ == "__main__":
    unittest.main()
