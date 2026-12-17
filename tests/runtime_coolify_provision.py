"""Provisioning candidate tests: all Coolify and Docker interactions mocked."""
import base64
import copy
import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

import core
import coolify_provision as p
import mobile_review as web


HOST = "paas-2"
SERVER = p.COOLIFY_SERVERS[HOST]
UUID = "service12345"
TARGET = {"host": HOST, "server_uuid": SERVER, "server": "paas-2",
          "project_uuid": "project12345", "project": "Home",
          "environment_uuid": "env12345678", "environment": "production",
          "destination_uuid": "destination123", "destination": "coolify"}
COMPOSE = """services:
  t3code:
    image: dizys/t3code-docker:latest
    restart: unless-stopped
    environment:
      TZ: "${TZ}"
      T3_SINGLE_PORT: "8080"
      T3_ALLOW_SUDO: "0"
    volumes:
      - home:/home/t3
      - services:/var/lib/t3code/services
      - workspace:/workspace
    ports:
      - "127.0.0.1:8089:8080"
    shm_size: 1gb
    stop_grace_period: 45s
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
volumes:
  home:
  services:
  workspace:
"""
ENV = {"TZ": "Europe/Amsterdam"}


def saved(**changes):
    return {"uuid": UUID, "name": "T3 Code",
            **{k: TARGET[k] for k in ("project_uuid", "environment_uuid", "server_uuid", "destination_uuid")},
            "compose_hash": hashlib.sha256(COMPOSE.encode()).hexdigest(),
            "generated_hash": "1" * 64, "env_hash": "2" * 64,
            "applications": ["t3code"], "databases": [], "has_domains": False,
            "public_databases": False, "status": "exited:unknown", **changes}


class ValidationTests(unittest.TestCase):
    def test_t3_compose(self):
        self.assertEqual(p.validate_compose(COMPOSE, ENV), ["t3code"])

    def test_disallowed_variants(self):
        for raw, env in (
            (COMPOSE.replace("127.0.0.1:8089", "0.0.0.0:8089"), ENV),
            (COMPOSE.replace("home:/home/t3", "/etc:/home/t3"), ENV),
            (COMPOSE.replace("restart: unless-stopped", "privileged: true"), ENV),
            (COMPOSE.replace("restart: unless-stopped", "network_mode: host"), ENV),
            (COMPOSE.replace("restart: unless-stopped", "build: ."), ENV),
            (COMPOSE.replace("TZ:", "SERVICE_FQDN_T3CODE:"), ENV),
            (COMPOSE.replace("TZ:", "API_TOKEN:"), ENV),
            (COMPOSE.replace("restart: unless-stopped", "image: other:latest"), ENV),
            (COMPOSE.replace("home:\n", "home:\n    external: true\n"), ENV),
            (COMPOSE, {}),
            (COMPOSE, {"TZ": "Europe/Amsterdam", "API_TOKEN": "fixture"}),
            (COMPOSE, {"TZ": "Europe/Amsterdam", "UNREFERENCED": "x"}),
            (COMPOSE, {"TZ": "line\nbreak"}),
            (COMPOSE.replace("services:", "services: &x", 1), ENV),
            ("services: [", ENV),
        ):
            with self.subTest(raw=raw, env=env), self.assertRaises(ValueError):
                p.validate_compose(raw, env)

    def test_target_ambiguous(self):
        group = {"projects": [{"uuid": TARGET["project_uuid"], "name": "Home", "environments": [
            {"uuid": TARGET["environment_uuid"], "name": "production"},
            {"uuid": "env23456789", "name": "test"}]}],
            "servers": [{"uuid": SERVER, "name": "paas-2", "can_host_resources": True,
                         "destinations": [{"uuid": TARGET["destination_uuid"], "name": "coolify"}]}]}
        with patch.object(p.cf, "list_provision_targets", return_value={"groups": [group]}):
            with self.assertRaises(ValueError):
                p.target(HOST)
            self.assertEqual(p.target(HOST, TARGET["project_uuid"], TARGET["environment_uuid"]), TARGET)

    def test_environment_pair_selects_explicit_token(self):
        with patch.dict(os.environ, {"COOLIFY_API_URL": "https://coolify.invalid/api/v1",
                                    "COOLIFY_API_TOKEN": "fixture" * 6}, clear=True), \
                patch.object(p, "read_secret") as read:
            self.assertEqual(p.config(), ("coolify.invalid", "fixture" * 6))
            read.assert_not_called()

    def test_empty_environment_token_keeps_complete_file_pair(self):
        with patch.dict(os.environ, {"COOLIFY_API_URL": "https://ignored.invalid",
                                    "COOLIFY_API_TOKEN": ""}, clear=True), \
                patch.object(p, "read_secret", side_effect=["https://file.invalid", "filefixture" * 4]) as read:
            self.assertEqual(p.config(), ("file.invalid", "filefixture" * 4))
            self.assertEqual(read.call_count, 2)

    def test_invalid_environment_pair_fails_closed(self):
        for url, token in (("", "fixture" * 6),
                           ("http://coolify.invalid", "fixture" * 6),
                           ("https://coolify.invalid", "short"),
                           ("https://coolify.invalid", "fixture\n" * 6)):
            with self.subTest(url=url), patch.dict(os.environ, {"COOLIFY_API_URL": url,
                    "COOLIFY_API_TOKEN": token}, clear=True), patch.object(p, "read_secret") as read:
                with self.assertRaisesRegex(ValueError, "missing or unsafe"):
                    p.config()
                read.assert_not_called()

    def test_environment_token_redacted_without_key_label(self):
        token = "fixture" * 6
        with patch.dict(os.environ, {"COOLIFY_API_TOKEN": token}, clear=True):
            self.assertEqual(core.redact("observed " + token), "observed [REDACTED]")

    def test_no_insecure_or_userinfo_url(self):
        for url in ("http://coolify.invalid", "https://user@coolify.invalid",
                    "https://coolify.invalid/other", "https://coolify.invalid?token=x",
                    "https://coolify.invalid:8443"):
            with patch.dict(os.environ, {}, clear=True), patch.object(p, "read_secret", side_effect=[url, "x" * 40]), self.assertRaises(ValueError):
                p.config()

    def test_config_edit_only_selected_environment_and_declared_port(self):
        changes = {"TZ": "UTC", "T3_PUBLIC_URL": "https://t3.example.com",
                   "T3_TRUST_PROXY_HEADERS": "1"}
        updated, full, before = p.config_edit(COMPOSE, ENV, "t3code", changes,
                                               ["https://t3.example.com:8080"])
        original = p.yaml.load(COMPOSE, Loader=p.UniqueLoader)
        after = p.yaml.load(updated, Loader=p.UniqueLoader)
        self.assertEqual(full, changes)
        self.assertEqual(before, {"TZ": "Europe/Amsterdam"})
        self.assertEqual(after["services"]["t3code"]["environment"]["T3_PUBLIC_URL"], "$" + "{T3_PUBLIC_URL}")
        del original["services"]["t3code"]["environment"]
        del after["services"]["t3code"]["environment"]
        self.assertEqual(after, original)
        self.assertEqual(p.validate_compose(updated, full, config_urls=True), ["t3code"])
        with self.assertRaises(ValueError):
            p.validate_compose(updated, full)

    def test_config_edit_rejects_unsafe_urls_ports_and_environment(self):
        for domains, env in (
            (["http://t3.example.com:8080"], {}),
            (["https://*.example.com:8080"], {}),
            (["https://user@t3.example.com:8080"], {}),
            (["https://t3.example.com:8080/path"], {}),
            (["https://t3.example.com:3773"], {}),
            (["https://t3.example.com:8080","https://t3.example.com:8080"], {}),
            ([], {"T3_SETUP_KEY":"fixture"}),
            ([], {"SERVICE_FQDN_T3CODE":"fixture"}),
            ([], {"T3_PUBLIC_URL":"https://t3.example.com/?secret=fixture"}),
            ([], {"T3_PUBLIC_URL":"https://user:fixture@t3.example.com"}),
            ([], {"TZ":"\nunsafe"}),
        ):
            with self.subTest(domains=domains,env=env), self.assertRaises(ValueError):
                p.config_edit(COMPOSE, ENV, "t3code", env, p.domain_list(domains))

    def test_config_edit_disallows_shared_reference(self):
        doc = p.yaml.load(COMPOSE, Loader=p.UniqueLoader)
        doc["services"]["other"] = {"image":"example/other:latest",
                                  "environment":{"OTHER_TZ":"$" + "{TZ}"}}
        with self.assertRaisesRegex(ValueError, "another component"):
            p.config_edit(p.yaml.safe_dump(doc), ENV, "t3code", {"TZ":"UTC"}, None)

    def test_application_domain_inventory_is_exact_and_projected(self):
        expected = {"t3code":{"uuid":"application123","domains":["https://t3.example.com:8080"]}}
        with patch.object(p.cf, "php_json", return_value=expected) as controller:
            self.assertEqual(p.app_routes(saved()), expected)
            self.assertIn("$url=$a->url", controller.call_args.args[0])
            self.assertIn(UUID, controller.call_args.args[0])
            self.assertIn(p.ROUTE_PROJECTION, controller.call_args.args[0])
            controller.return_value = {"t3code":{"uuid":"application123","domains":[]}}
            self.assertEqual(p.app_routes(saved()), controller.return_value)
            for bad in ({"t3code":{"uuid":"application123","domains":["http://t3.example.com:8080"]}},
                        {"t3code":{"uuid":"application123","domains":[],"sensitive":"fixture"}},
                        {}, []):
                controller.return_value = bad
                with self.assertRaises(ValueError):
                    p.app_routes(saved())

    def test_apply_submission_uses_same_port_aware_projection(self):
        before = {k:v for k,v in saved().items() if k != "status"}
        routes = {"t3code":{"uuid":"application123","domains":["https://t3.example.com:8080"]}}
        with patch.object(p.cf,"php_json",return_value={"activity_id":99}) as controller:
            self.assertEqual(p.start_configured(before,routes),{"activity_id":99})
            command = controller.call_args.args[0]
            self.assertIn(p.ROUTE_PROJECTION,command)
            self.assertIn("pullLatestImages:false",command)
            self.assertIn('if($routes!==$e["routes"])',command)

    def test_redirect_is_not_followed(self):
        with patch.object(p, "config", return_value=("coolify.invalid", "fixture" * 6)), \
                patch.object(p.http.client, "HTTPSConnection") as factory:
            connection = factory.return_value
            response = connection.getresponse.return_value
            response.status = 302
            with self.assertRaises(p.ApiError) as err:
                p.request("GET", "/projects/project12345")
            self.assertEqual(err.exception.status, 302)
            connection.request.assert_called_once()
            response.read.assert_not_called()
            connection.close.assert_called_once()


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.enterContext(patch.object(core, "DATA", Path(folder.name)))
        self.target = self.enterContext(patch.object(p, "target", return_value=TARGET))
        self.matches = self.enterContext(patch.object(p, "matching_name", return_value=[]))
        self.access = self.enterContext(patch.object(p, "access_check"))
        self.api = self.enterContext(patch.object(p, "request"))
        self.observed = self.enterContext(patch.object(p, "observe", return_value=saved()))
        self.snapshot = self.enterContext(patch.object(p.cf, "snapshot", return_value=[]))
        self.env = self.enterContext(patch.object(p, "verify_env", return_value=True))
        self.start = self.enterContext(patch.object(p, "start_initial"))
        self.activity = self.enterContext(patch.object(p, "activity_state"))
        self.run = self.enterContext(patch.object(core, "run"))

    def prepare(self):
        return p.prepare_create(HOST, "T3 Code", COMPOSE, ENV)

    def approve(self, card):
        nonce = core.issue_card(card)
        self.assertEqual(core.ui_decide(card["id"], nonce, "approve")["state"], "queued")
        self.assertTrue(core.worker_once())
        return core.job_status(card["id"])

    def create(self):
        self.matches.side_effect = [[], [], [{"name": "T3 Code", "uuid": UUID}]]
        self.api.side_effect = [{"uuid": UUID}, []]
        card = self.prepare()
        result = self.approve(card)
        self.assertEqual(result["state"], "succeeded", result)
        self.assertEqual(result["result"]["outcome"], "created_verified")
        self.matches.side_effect = None
        return card, result

    def test_no_write_before_approval_and_rejection(self):
        a = self.prepare()
        self.api.assert_not_called()
        self.start.assert_not_called()
        nonce = core.issue_card(a)
        self.assertEqual(core.ui_decide(a["id"], nonce, "reject")["state"], "rejected")
        self.assertFalse(core.worker_once())
        self.api.assert_not_called()
        with self.assertRaises(ValueError):
            core.ui_decide(a["id"], nonce, "approve")

    def test_expired_no_execution(self):
        a = self.prepare()
        nonce = core.issue_card(a)
        with core.transaction() as db:
            db.execute("UPDATE actions SET expires=0 WHERE id=?", (a["id"],))
        with self.assertRaises(ValueError):
            core.ui_decide(a["id"], nonce, "approve")
        self.assertFalse(core.worker_once())
        self.api.assert_not_called()

    def test_pending_scope_bound_and_recovery(self):
        a = self.prepare()
        old = core.issue_card(a)
        reopened = core.pending_approval(a["id"])
        self.assertEqual(a["script"], reopened["script"])
        self.assertEqual(a["provision_fingerprint"], reopened["provision_fingerprint"])
        new = core.issue_card(reopened)
        with self.assertRaises(ValueError):
            core.ui_decide(a["id"], old, "approve")
        with core.transaction() as db:
            envelope = json.loads(db.execute("SELECT container FROM actions WHERE id=?", (a["id"],)).fetchone()[0])
            envelope["plan"]["env"]["TZ"] = "UTC"
            envelope["fingerprint"] = p.digest(envelope["plan"])
            db.execute("UPDATE actions SET container=? WHERE id=?", (json.dumps(envelope), a["id"]))
        with self.assertRaises(ValueError):
            core.ui_decide(a["id"], new, "approve")
        self.api.assert_not_called()

    def test_web_csrf_fingerprint(self):
        a = self.prepare()
        sid, _ = web.create_session(time.time() + 120, a["id"])
        secret = web.session(sid, a["id"])[0]
        with self.assertRaises(ValueError):
            web.web_decide(sid, a["id"], web.csrf_for(secret, a["id"]), "approve")
        csrf = web.csrf_for(secret, a["id"], a["provision_fingerprint"])
        self.assertEqual(web.web_decide(sid, a["id"], csrf, "reject")["state"], "rejected")
        self.assertFalse(core.worker_once())

    def test_duplicate_existing_and_pending(self):
        self.matches.return_value = [{"name": "T3 Code"}]
        with self.assertRaises(ValueError):
            self.prepare()
        self.matches.return_value = []
        self.prepare()
        with self.assertRaises(ValueError):
            self.prepare()
        self.api.assert_not_called()

    def test_create_and_configure_without_deploy(self):
        a, result = self.create()
        calls = self.api.call_args_list
        self.assertEqual(len(calls), 2)
        method, path, body = calls[0].args
        self.assertEqual((method, path), ("POST", "/services"))
        self.assertFalse(body["instant_deploy"])
        self.assertFalse(body["connect_to_docker_network"])
        self.assertEqual(base64.b64decode(body["docker_compose_raw"]).decode(), COMPOSE)
        self.assertEqual(calls[1].args, ("PATCH", "/services/" + UUID + "/envs/bulk",
                         {"data": [{"key": "TZ", "value": "Europe/Amsterdam", "is_literal": True}]}))
        self.assertEqual(result["result"]["verification"]["service_uuid"], UUID)
        self.start.assert_not_called()

    def test_changed_placement_before_write(self):
        a = self.prepare()
        self.target.return_value = dict(TARGET, destination_uuid="anotherdest123")
        result = self.approve(a)
        self.assertEqual(result["result"]["outcome"], "blocked_scope_changed")
        self.api.assert_not_called()

    def test_unknown_create_not_replayed(self):
        a = self.prepare()
        self.api.side_effect = p.ApiError()
        result = self.approve(a)
        self.assertEqual(result["result"]["outcome"], "submission_unconfirmed")
        self.api.assert_called_once()
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(core.worker_once())

    def test_partial_env_preserves_created_uuid(self):
        self.matches.side_effect = [[], [], [{"name": "T3 Code", "uuid": UUID}]]
        self.api.side_effect = [{"uuid": UUID}, p.ApiError(422)]
        a = self.prepare()
        result = self.approve(a)
        self.assertEqual(result["result"]["outcome"], "created_partial")
        self.assertEqual(result["result"]["verification"]["service_uuid"], UUID)
        self.start.assert_not_called()
        self.assertFalse(core.worker_once())

    def test_first_deploy_requires_verified_create(self):
        with self.assertRaises(ValueError):
            p.prepare_deploy(HOST, UUID)
        self.start.assert_not_called()

    def test_first_deploy_exact_activity_and_runtime(self):
        self.create()
        d = p.prepare_deploy(HOST, UUID)
        self.start.assert_not_called()
        self.start.return_value = {"activity_id": 12}
        self.activity.return_value = {"status": "finished", "exit_code": 0}
        self.snapshot.side_effect = [[], [{"name": "/t3code-" + UUID, "tag": "dizys/t3code-docker:latest",
                                          "image_id": "sha256:" + "1" * 64, "state": "running", "health": "healthy"}]]
        self.run.return_value = {"exit_code": 0, "output": "sha256:" + "1" * 64}
        result = self.approve(d)
        self.assertEqual(result["state"], "succeeded", result)
        self.assertEqual(result["result"]["outcome"], "verified_runtime")
        self.activity.assert_called_once_with(UUID, 12)

    def test_deploy_stale_env_blocked(self):
        self.create()
        a = p.prepare_deploy(HOST, UUID)
        self.observed.return_value = saved(env_hash="3" * 64)
        result = self.approve(a)
        self.assertEqual(result["result"]["outcome"], "blocked_scope_changed")
        self.start.assert_not_called()


    def config_fixture(self, env=None, domains=None):
        self.create()
        self.api.reset_mock()
        self.api.side_effect = None
        self.api.return_value = {}
        self.before = saved(status="running:healthy")
        self.observed.return_value = self.before
        self.old_routes = {"t3code":{"uuid":"application123","domains":[]}}
        self.routes = self.enterContext(patch.object(p, "app_routes", return_value=self.old_routes))
        self.config_env = env if env is not None else {"TZ":"UTC", "T3_PUBLIC_URL":"https://t3.example.com"}
        self.config_domains = domains if domains is not None else ["https://t3.example.com:8080"]
        self.before_meta = {"other_hash":"3"*64,
                            "selected":{k:{"count":int(k in ENV),"editable":True} for k in self.config_env}}
        self.after_meta = {"other_hash":"3"*64,
                           "selected":{k:{"count":1,"editable":True} for k in self.config_env}}
        self.metadata = self.enterContext(patch.object(p,"config_env_state",return_value=self.before_meta))
        self.running = [{"id":"a"*64,"name":"/t3code-"+UUID,"tag":"dizys/t3code-docker:latest",
                         "image_id":"sha256:"+"1"*64,"state":"running","health":"healthy"}]
        self.snapshot.return_value = self.running
        self.run.return_value = {"exit_code":0,"output":"sha256:"+"1"*64}
        return p.prepare_configure(HOST, UUID, "t3code", self.config_domains, self.config_env)

    def complete_config(self, action):
        updated, _, _ = p.config_edit(COMPOSE, ENV, "t3code", self.config_env, self.config_domains)
        intermediate = saved(compose_hash=hashlib.sha256(updated.encode()).hexdigest(),
                             generated_hash="4"*64, env_hash="5"*64,status="running:healthy")
        final = dict(intermediate, generated_hash="6"*64, has_domains=bool(self.config_domains))
        self.final_routes = {"t3code":{"uuid":"application123","domains":self.config_domains}}
        self.observed.side_effect = [self.before,intermediate,final]
        self.routes.side_effect = [self.old_routes,self.old_routes,self.final_routes]
        self.metadata.side_effect = [self.before_meta,self.after_meta,self.after_meta]
        result = self.approve(action)
        self.assertEqual(result["state"], "succeeded", result)
        self.assertEqual(result["result"]["outcome"], "configured_verified", result)
        self.observed.side_effect = None
        self.observed.return_value = final
        self.routes.side_effect = None
        self.routes.return_value = self.final_routes
        self.metadata.side_effect = None
        self.metadata.return_value = self.after_meta
        return result

    def test_configure_no_write_before_approval_exact_scope_and_no_deploy(self):
        action = self.config_fixture()
        self.api.assert_not_called()
        self.start.assert_not_called()
        self.assertEqual(action["operation"],"configure")
        self.assertIn("https://t3.example.com:8080",action["script"])
        self.assertIn("Europe/Amsterdam -> UTC", action["script"])
        self.assertIn("geen automatische deployment",action["impact"])
        self.assertEqual(core.pending_approval(action["id"])["provision_fingerprint"],
                         action["provision_fingerprint"])
        result = self.complete_config(action)
        calls = self.api.call_args_list
        self.assertEqual(len(calls),3)
        method,path,body = calls[0].args
        self.assertEqual((method,path),("PATCH","/services/"+UUID))
        self.assertIs(body["instant_deploy"],False)
        self.assertEqual(set(body),{"docker_compose_raw","instant_deploy"})
        self.assertEqual(calls[1].args,("PATCH","/services/"+UUID+"/envs/bulk",
                        {"data":[{"key":k,"value":v,"is_literal":True}
                                 for k,v in sorted(self.config_env.items())]}))
        self.assertEqual(calls[2].args,("PATCH","/services/"+UUID+"/applications/application123",
                                      {"url":"https://t3.example.com:8080"}))
        self.assertEqual(result["result"]["verification"]["env_keys_verified"], sorted(self.config_env))
        self.start.assert_not_called()

    def test_configure_rejected_without_write(self):
        action = self.config_fixture()
        nonce = core.issue_card(action)
        self.assertEqual(core.ui_decide(action["id"],nonce,"reject")["state"],"rejected")
        self.assertFalse(core.worker_once())
        self.api.assert_not_called()

    def test_configure_changed_scope_blocks_write(self):
        action = self.config_fixture()
        self.observed.return_value = dict(self.before, env_hash="9"*64)
        result = self.approve(action)
        self.assertEqual(result["result"]["outcome"],"blocked_scope_changed")
        self.api.assert_not_called()

    def test_configure_partial_write_never_replays(self):
        action = self.config_fixture()
        self.api.side_effect = [{},p.ApiError(422)]
        result = self.approve(action)
        self.assertEqual(result["state"],"failed_or_unknown")
        self.assertEqual(result["result"]["outcome"],"configured_partial")
        self.assertEqual(self.api.call_count,2)
        with self.assertRaises(ValueError):
            p.prepare_configure(HOST,UUID,"t3code",self.config_domains,self.config_env)
        self.assertEqual(self.api.call_count,2)

    def test_configure_unknown_existing_env_refused(self):
        action = self.config_fixture()
        nonce = core.issue_card(action)
        core.ui_decide(action["id"],nonce,"reject")
        self.before_meta["selected"]["T3_PUBLIC_URL"]["count"] = 1
        with self.assertRaisesRegex(ValueError,"not part of approved"):
            p.prepare_configure(HOST,UUID,"t3code",self.config_domains,self.config_env)
        self.api.assert_not_called()

    def test_configured_deploy_is_separate_and_replaces_exact_runtime(self):
        action = self.config_fixture()
        self.complete_config(action)
        self.api.reset_mock()
        with patch.object(p,"start_configured",return_value={"activity_id":99}) as start:
            deploy = p.prepare_deploy(HOST,UUID,900,action["id"])
            start.assert_not_called()
            self.assertEqual(deploy["operation"],"apply_config")
            self.assertIn("https://t3.example.com:8080", deploy["script"])
            self.activity.return_value = {"status":"finished","exit_code":0}
            replacement = [dict(self.running[0],id="b"*64)]
            self.snapshot.side_effect = [self.running,replacement]
            result = self.approve(deploy)
            self.assertEqual(result["state"],"succeeded",result)
            self.assertEqual(result["result"]["outcome"],"verified_runtime")
            start.assert_called_once()
            self.api.assert_not_called()
            self.snapshot.side_effect = None
            self.snapshot.return_value = replacement
            with self.assertRaises(ValueError):
                p.prepare_deploy(HOST,UUID,900,action["id"])

    def test_configured_deploy_domain_change_blocks_submission(self):
        action = self.config_fixture()
        self.complete_config(action)
        deploy = p.prepare_deploy(HOST,UUID,900,action["id"])
        self.routes.return_value = {"t3code":{"uuid":"application123","domains":["https://other.example.com:8080"]}}
        with patch.object(p,"start_configured") as start:
            result = self.approve(deploy)
            self.assertEqual(result["result"]["outcome"],"blocked_preflight")
            start.assert_not_called()


    def legacy_partial_domain(self):
        action = self.config_fixture(env={})
        # Emulate old FQDN-only readback: write returned, canonical host was
        # saved without :8080 in the old projection, no deploy occurred.
        final = dict(self.before,has_domains=True)
        legacy_routes = {"t3code":{"uuid":"application123","domains":["https://t3.example.com"]}}
        self.observed.side_effect = [self.before,self.before,final]
        self.routes.side_effect = [self.old_routes,self.old_routes,legacy_routes]
        result = self.approve(action)
        self.assertEqual(result["state"],"failed_or_unknown",result)
        self.assertEqual(result["result"]["outcome"],"configured_partial")
        self.assertEqual(result["result"]["verification"]["last_write"],"domain")
        self.observed.side_effect = None
        self.observed.return_value = final
        self.routes.side_effect = None
        self.routes.return_value = {"t3code":{"uuid":"application123","domains":self.config_domains}}
        self.api.reset_mock()
        return action

    def test_reconciled_domain_never_rewrites_and_requires_new_approval(self):
        action = self.legacy_partial_domain()
        with patch.object(p,"start_configured",return_value={"activity_id":99}) as start:
            deploy = p.prepare_deploy(HOST,UUID,900,action["id"])
            start.assert_not_called()
            self.api.assert_not_called()
            self.assertIn("read-only bevestigd",deploy["script"])
            with self.assertRaises(ValueError):
                p.prepare_deploy(HOST,UUID,900,action["id"])
            self.activity.return_value = {"status":"finished","exit_code":0}
            replacement = [dict(self.running[0],id="b"*64)]
            self.snapshot.side_effect = [self.running,replacement]
            self.observed.side_effect = [self.observed.return_value,
                                         dict(self.observed.return_value,generated_hash="7"*64)]
            result = self.approve(deploy)
            self.observed.side_effect = None
            self.observed.return_value = dict(self.observed.return_value,generated_hash="7"*64)
            self.assertEqual(result["state"],"succeeded",result)
            self.assertEqual(result["result"]["outcome"],"verified_runtime")
            self.assertEqual(result["result"]["verification"]["generated_hash_after"],"7"*64)
            self.assertEqual(core.job_status(action["id"])["state"],"failed_or_unknown")
            self.api.assert_not_called()
            start.assert_called_once()
            self.snapshot.side_effect = None
            self.snapshot.return_value = replacement
            # A completed recovery must not block a future independent edit.
            self.assertEqual(p.prepare_configure(HOST,UUID,"t3code",["https://other.example.com:8080"],{})["operation"],"configure")

    def test_reconciliation_requires_exact_port_and_unchanged_hashes(self):
        action = self.legacy_partial_domain()
        with patch.object(p,"start_configured") as start:
            for domain in ("https://t3.example.com","https://t3.example.com:3773","https://other.example.com:8080"):
                self.routes.return_value = {"t3code":{"uuid":"application123","domains":[domain]}}
                with self.assertRaises(ValueError):
                    p.prepare_deploy(HOST,UUID,900,action["id"])
            self.routes.return_value = {"t3code":{"uuid":"application123","domains":self.config_domains}}
            self.observed.return_value = dict(self.observed.return_value,env_hash="9"*64)
            with self.assertRaises(ValueError):
                p.prepare_deploy(HOST,UUID,900,action["id"])
            self.api.assert_not_called()
            start.assert_not_called()

    def test_reconciled_apply_checks_port_again_after_approval(self):
        action = self.legacy_partial_domain()
        deploy = p.prepare_deploy(HOST,UUID,900,action["id"])
        self.routes.return_value = {"t3code":{"uuid":"application123","domains":["https://t3.example.com"]}}
        with patch.object(p,"start_configured") as start:
            result = self.approve(deploy)
            self.assertEqual(result["result"]["outcome"],"blocked_preflight")
            start.assert_not_called()
            self.api.assert_not_called()


    def legacy_apply_timeout(self):
        action = self.legacy_partial_domain()
        with patch.object(p,"start_configured",return_value={"activity_id":99}) as start:
            deploy = p.prepare_deploy(HOST,UUID,900,action["id"])
            self.activity.return_value = {"status":"finished","exit_code":0}
            replacement = [dict(self.running[0],id="b"*64)]
            self.snapshot.side_effect = [self.running,replacement]
            result = self.approve(deploy)
            self.assertEqual(result["state"],"succeeded",result)
            start.assert_called_once()
        # Emulate the old final verification timeout, preserving exact job evidence.
        stored = dict(result["result"],exit_code=124,outcome="runtime_unverified",
                      output="Activity finished but runtime not confirmed.")
        with core.transaction() as db:
            db.execute("UPDATE actions SET state='failed_or_unknown',result=? WHERE id=?",
                       (json.dumps(stored),deploy["id"]))
        self.snapshot.side_effect = None
        self.snapshot.return_value = replacement
        self.observed.return_value = dict(self.observed.return_value,generated_hash="7"*64)
        self.api.reset_mock()
        return action,deploy

    def test_legacy_apply_timeout_allows_exact_new_config_without_replay(self):
        original,deploy = self.legacy_apply_timeout()
        with patch.object(p,"start_configured") as start:
            # New change allowed only after read-only verification of the old apply.
            card = p.prepare_configure(HOST,UUID,"t3code",["https://other.example.com:8080"],{})
            self.assertIn(deploy["id"],card["script"])
            self.assertIn("Geen herhaling",card["script"])
            self.api.assert_not_called()
            start.assert_not_called()
            self.assertEqual(core.job_status(original["id"])["state"],"failed_or_unknown")
            self.assertEqual(core.job_status(deploy["id"])["state"],"failed_or_unknown")
            with self.assertRaises(ValueError):
                p.prepare_configure(HOST,UUID,"t3code",["https://other.example.com:8080"],{})

    def test_legacy_apply_reconciliation_rejects_unrelated_or_runtime_changes(self):
        original,deploy = self.legacy_apply_timeout()
        good = self.observed.return_value
        runtime = self.snapshot.return_value
        for key in ("compose_hash","env_hash"):
            self.observed.return_value = dict(good,**{key:"9"*64})
            with self.assertRaises(ValueError):
                p.prepare_configure(HOST,UUID,"t3code",["https://other.example.com:8080"],{})
        self.observed.return_value = good
        self.snapshot.return_value = [dict(runtime[0],id="c"*64)]
        with self.assertRaises(ValueError):
            p.prepare_configure(HOST,UUID,"t3code",["https://other.example.com:8080"],{})
        self.snapshot.return_value = runtime
        self.activity.return_value = {"status":"finished","exit_code":1}
        with self.assertRaises(ValueError):
            p.prepare_configure(HOST,UUID,"t3code",["https://other.example.com:8080"],{})
        self.api.assert_not_called()

    def test_post_apply_allows_only_derived_hash_change(self):
        before = saved()
        self.assertTrue(p.same_applied_config(dict(before,generated_hash="7"*64),before))
        self.assertFalse(p.same_config(dict(before,generated_hash="7"*64),before))
        for key in ("compose_hash","env_hash","server_uuid","has_domains"):
            self.assertFalse(p.same_applied_config(dict(before,**{key:"different"}),before))
