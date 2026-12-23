"""Coolify application lifecycle: create, clone, delete. All Coolify calls mocked."""
import json
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import coolify_app_config as cac
import coolify_app_lifecycle as lc
import coolify_dns

APP = "ybahownqb0cx5h3l8aphgslt"
NEW = "newapp0000000000000000ab"
GH = "ghapp00000000000000000ab"
DNSTOKEN = "dnsint000000000000000000"
HERE, ELSEWHERE = "192.0.2.10", "198.51.100.7"
SERVER = cac.COOLIFY_SERVERS["paas-1"]
TARGET = {"host": "paas-1", "server_uuid": SERVER, "server": "paas-1", "project_uuid": "proj0000000000000000000a",
          "project": "Lab", "environment_uuid": "envi0000000000000000000a", "environment": "production",
          "destination_uuid": "dest0000000000000000000a", "destination": "coolify"}


def env_row(key, value="x", hidden=False, matches=None):
    e = {"key": key, "uuid": "env" + key.lower().replace("_", "").ljust(10, "x"), "flags": {}, "empty": value == "",
         "value": None if hidden else value, "value_hidden": hidden}
    if matches is not None:
        e["matches_requested"] = matches
    return e


def observed(uuid, env=(), domains=(), status="exited", name="web"):
    return {"uuid": uuid, "name": name, "build_pack": "dockerfile", "git_branch": "main", "status": status,
            "server_uuid": SERVER, "server": "paas-1", "domains": list(domains), "preview_count": 0,
            "destination_uuid": TARGET["destination_uuid"], "environment_uuid": TARGET["environment_uuid"],
            "env": list(env), "env_digest": "d" * 64, "other_digest": "o" * 64}


REAL_PROBE_DOMAINS = lc.probe_domains


class FakeApi:
    """Routes (method, path) to responses and records every call."""
    def __init__(self):
        self.calls = []
        self.routes = {}
        self.deleted = False

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        if method == "GET" and path == "/applications/" + APP and self.deleted:
            raise lc.provision.ApiError(404)
        for (m, pattern), value in self.routes.items():
            if m == method and re.fullmatch(pattern, path):
                if isinstance(value, Exception):
                    raise value
                return value(body) if callable(value) else value
        raise AssertionError("unexpected API call " + method + " " + path)

    def writes(self):
        return [(m, p) for m, p, _ in self.calls if m != "GET"]


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.enterContext(patch.object(core, "DATA", Path(folder.name)))
        self.enterContext(patch.dict(os.environ, {"PUBLIC_URL": "https://mcp.example.invalid"}))
        self.api = FakeApi()
        self.proxied = False
        self.zones, self.automatic, self.records, self.default_address = True, False, [], HERE
        self.api.routes = {
            ("GET", r"/github-apps"): [{"id": 3, "uuid": GH, "name": "lab-gh", "organization": "example",
                                         "client_secret": "never-shown", "private_key_id": 9}],
            ("GET", r"/github-apps/3/repositories"): {"repositories": [{"full_name": "example/site", "private": True,
                                                                         "default_branch": "main"}]},
            ("GET", r"/github-apps/3/repositories/example/site/branches"): {"branches": [{"name": "main"}, {"name": "dev"}]},
            ("GET", r"/dns/zones"): lambda body: [{"zone": "example.invalid", "account_name": "a", "integration_token_uuid": DNSTOKEN,
                                                    "integration_token_name": "dns", "managed_records_count": 0}] if self.zones else [],
            ("GET", r"/security/integration-tokens"): lambda body: [{"uuid": DNSTOKEN, "automatic_dns": self.automatic, "proxied_dns": self.proxied}],
            ("GET", r"/applications/[a-z0-9]+/dns"): lambda body: self.dns_status(),
            ("GET", r"/security/keys"): [{"uuid": "key00000000000000000000a", "name": "deploy", "private_key": "-----BEGIN never",
                                          "fingerprint": "SHA256:abc", "is_git_related": True}],
            ("GET", r"/servers/.*/domains"): [{"ip": "192.0.2.10", "domains": ["https://taken.example.invalid"]}],
            ("GET", r"/applications/" + APP): {"uuid": APP, "build_pack": "dockerfile", "git_branch": "main",
                                               "git_repository": "https://user:tok@git.example.invalid/example/site",
                                               "fqdn": "https://web.example.invalid", "private_key_id": None},
            ("GET", r"/applications/" + NEW): lambda body: dict(self.saved),
            ("GET", r"/applications/([a-z0-9]+)/scheduled-tasks"): self.get_tasks,
            ("GET", r"/applications/[a-z0-9]+/storages"): {"persistent_storages": [{"name": "data", "mount_path": "/data"}],
                                                            "file_storages": []},
            ("POST", r"/applications/(public|private-github-app|private-deploy-key)"): self.create,
            ("POST", r"/applications/" + APP + "/clone"): self.clone_app,
            ("POST", r"/applications/" + NEW + r"/move"): {"message": "ok"},
            ("PATCH", r"/applications/" + NEW): lambda body: self.saved.update(body) or {"uuid": NEW},
            ("PATCH", r"/applications/" + NEW + r"/scheduled-tasks/.*"): self.disable_task,
            ("PATCH", r"/applications/" + NEW + r"/envs/bulk"): [],
            ("POST", r"/applications/" + NEW + r"/start\?force=false"): {"deployment_uuid": "dep00000000000000000000a"},
            ("DELETE", r"/applications/" + APP + r"\?.*"): self.mark_deleted,
        }
        self.enterContext(patch.object(lc.provision, "request", self.api))
        self.enterContext(patch.object(cac.provision, "request", self.api))
        groups = {"groups": [{"projects": [{"uuid": TARGET["project_uuid"], "name": "Lab", "environments": [
                      {"uuid": TARGET["environment_uuid"], "name": "production"}]}],
                  "servers": [{"uuid": SERVER, "name": "paas-1", "can_host_resources": True, "destinations": [
                      {"uuid": TARGET["destination_uuid"], "name": "coolify"}]}]}]}
        self.enterContext(patch.object(lc.cf, "list_provision_targets", return_value=groups))
        self.enterContext(patch.object(lc.provision.cf, "list_provision_targets", return_value=groups))
        self.inventory = self.enterContext(patch.object(lc.deployments, "list_application_inventory",
                                                        return_value=[{"name": "web", "uuid": APP, "server_uuid": SERVER}]))
        self.deploys = self.enterContext(patch.object(lc.deployments, "list_deployments",
                                                      return_value={"items": [{"deployment_state": "succeeded"}]}))
        self.status = self.enterContext(patch.object(lc.deployments, "deployment_status",
                                                     return_value={"deployment_state": "succeeded"}))
        self.enterContext(patch.object(lc, "probe_domains", lambda host, hosts, addresses=(): {h: "ok" for h in hosts}))
        self.enterContext(patch.object(lc.time, "sleep"))
        self.dns = {}  # hostname -> observe() fields; default: a wildcard to another address
        self.enterContext(patch.object(coolify_dns, "observe", lambda h: {
            "hostname": h, "status": "wildcard", "zone": "example.invalid", "addresses": [ELSEWHERE], "cname": [], **self.dns.get(h, {})}))
        self.apps = {APP: observed(APP, [env_row("DATABASE_URL", hidden=True), env_row("TZ", "UTC")],
                                   ["https://web.example.invalid"], "running:healthy")}
        self.enterContext(patch.object(cac, "observe", self.observe))
        self.saved = {}
        self.tasks = {APP: [{"uuid": "task0000000000000000000a", "name": "nightly", "frequency": "@daily",
                             "enabled": True, "command": "run-hidden-cmd"}]}
        self.volumes = ["%s-data" % APP]
        self.enterContext(patch.object(lc, "docker_names", self.docker_names))

    def dns_status(self):
        provider = {"integration_token_uuid": DNSTOKEN, "integration_token_name": "dns", "zone": "example.invalid",
                    "automatic_dns": self.automatic, "proxied_dns": self.proxied}
        return {"default_address": self.default_address, "public_addresses": [HERE], "hostnames": [
            {"hostname": "web.example.invalid", "providers": [provider] if self.zones else [], "records": list(self.records)}]}

    def docker_names(self, host, what, uuid):
        if what == "containers":
            return [] if self.api.deleted else [uuid + "-web"]
        return list(self.volumes)

    def get_tasks(self, body):
        path = self.api.calls[-1][1]
        return json.loads(json.dumps(self.tasks.get(path.split("/")[2], [])))

    def disable_task(self, body):
        for t in self.tasks.get(NEW, []):
            t.update(body)
        return {"uuid": "task"}

    def create(self, body):
        self.saved = {"uuid": NEW, "source_id": 3 if "github_app_uuid" in body else 0, "source_type": "App\\Models\\GithubApp",
                      "private_key_id": 7 if "private_key_uuid" in body else None,
                      **{k: v for k, v in body.items() if k not in ("instant_deploy", "github_app_uuid", "private_key_uuid")}}
        return {"uuid": NEW}

    def clone_app(self, body):
        self.saved = {"uuid": NEW, "name": body["name"], "git_branch": "main", "build_pack": "dockerfile",
                      "git_repository": "https://user:tok@git.example.invalid/example/site", "is_auto_deploy_enabled": True}
        self.tasks[NEW] = json.loads(json.dumps(self.tasks[APP]))
        return {"uuid": NEW}

    def mark_deleted(self, body):
        self.api.deleted = True
        return {"message": "queued"}

    def observe(self, uuid, want=None):
        s = json.loads(json.dumps(self.apps[uuid]))
        for e in s["env"]:
            if want and e["key"] in want:
                e["matches_requested"] = True
        return s

    def store_secret(self, app, key, finished):
        import secret_entry
        with core.transaction() as db:
            secret_entry.tables(db)
            db.execute("INSERT INTO web_secret_slots VALUES (?,?,?,?,?,?,?,?,?)",
                       ("slot-" + key + str(finished), app, "x", key, 0, finished + 600, "stored_verified", "stored_verified", finished))

    def approve(self, card):
        nonce = core.issue_card(card)
        self.assertEqual(core.ui_decide(card["id"], nonce, "approve")["state"], "queued")
        self.assertTrue(core.worker_once())
        return core.job_status(card["id"])

    def provision(self, **kw):
        args = dict(host="paas-1", name="site", source="github_app", repository="example/site", branch="main",
                    build_pack="dockerfile", ports_exposes="8080", domains=["https://site.example.invalid"], settings=None,
                    env={"TZ": "Europe/Amsterdam"}, secret_keys=None, project_uuid=None, environment_uuid=None,
                    destination_uuid=None, github_app_uuid=GH, private_key_uuid=None, deploy=True, timeout=300)
        args.update(kw)
        return lc.prepare_provision(*args.values())

    def clone(self, **kw):
        args = dict(app_uuid=APP, name="web-staging", domains=["https://staging.example.invalid"], host=None,
                    destination_uuid=None, environment_uuid=None, settings=None, env=None, secret_keys=None,
                    clone_volumes=False, keep_scheduled_tasks=False, auto_deploy=None, deploy=True, timeout=300)
        args.update(kw)
        return lc.prepare_clone(*args.values())


class ReadTests(Base):
    def test_sources_never_return_key_material(self):
        out = json.dumps(lc.sources())
        self.assertNotIn("never", out)
        self.assertIn("SHA256:abc", out)
        self.assertEqual(lc.sources(GH)["repositories"][0]["repository"], "example/site")
        self.assertEqual(lc.sources(GH, "example/site")["branches"], ["dev", "main"])
        for bad in ("../servers", "example/..", "a/b/c"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                lc.sources(GH, bad)
        self.assertEqual(self.api.writes(), [])

    def test_inspect_strips_credentials_and_commands(self):
        out = lc.inspect(APP)
        text = json.dumps(out)
        self.assertNotIn("tok", out["repository"])
        self.assertNotIn("run-hidden-cmd", text)
        self.api.routes[("GET", r"/applications/" + APP)] = {"uuid": APP, "start_command": "app --password hunter2",
                                                              "git_repository": "https://u:p@git.example.invalid/a/b"}
        self.assertNotIn("hunter2", json.dumps(lc.inspect(APP)))
        self.assertEqual(out["data_keys"], ["DATABASE_URL"])
        self.assertEqual(self.api.writes(), [])


class SettingsTests(unittest.TestCase):
    def test_types_secrets_and_unknown_fields(self):
        ok = lc.check_settings({"custom_docker_run_options": "--cap-add=NET_ADMIN", "is_gpu_enabled": True,
                                "health_check_interval": 30, "docker_compose_domains": [{"name": "web", "domain": "https://a.example.invalid"}]})
        self.assertEqual(list(ok), sorted(ok))
        for bad in ({"git_https_password": "x"}, {"manual_webhook_secret_github": "x"}, {"nope": 1},
                    {"pre_deployment_command": "curl -H 'Authorization: Bearer x' https://a.example.invalid"},
                    {"custom_docker_run_options": "--env PASSWORD=hunter2"}, {"start_command": "app --token abc"},
                    {"git_repository": "https://u:p@git.example.invalid/a/b"},
                    {"is_gpu_enabled": "yes"}, {"health_check_interval": True}, {"name": 1}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                lc.check_settings(bad)

    def test_every_coolify_type_is_reachable_and_no_overlap(self):
        groups = [lc.STRING_FIELDS, lc.BOOL_FIELDS, lc.INT_FIELDS, lc.LIST_FIELDS, lc.SECRET_FIELDS]
        self.assertEqual(sum(len(g) for g in groups), len(set().union(*groups)))
        self.assertTrue(lc.SECURITY_FIELDS <= lc.STRING_FIELDS | lc.BOOL_FIELDS)


class ProvisionTests(Base):
    def test_one_card_creates_configures_deploys_and_verifies(self):
        self.apps[NEW] = observed(NEW, [env_row("TZ", "Europe/Amsterdam")], ["https://site.example.invalid"], "running:healthy")
        card = self.provision()
        self.assertEqual(self.api.writes(), [])
        self.assertEqual(card["operation"], "provision_deploy")
        self.assertEqual(core.risk_for(card), "disruptive / Coolify application provisioning and deployment")
        job = self.approve(card)
        self.assertEqual(job["result"]["outcome"], "deployed_verified", job)
        create = next(b for m, p, b in self.api.calls if p == "/applications/private-github-app")
        self.assertFalse(create["instant_deploy"])
        self.assertEqual(create["github_app_uuid"], GH)
        self.assertEqual([p for m, p in self.api.writes()], ["/applications/private-github-app",
                                                              f"/applications/{NEW}/envs/bulk",
                                                              f"/applications/{NEW}/start?force=false"])

    def test_preflight_refusals_create_no_card(self):
        for kw in ({"domains": ["https://taken.example.invalid"]}, {"name": "web"}, {"branch": "missing"},
                   {"repository": "other/repo"}, {"env": {"API_TOKEN": "x"}}, {"settings": {"http_basic_auth_password": "x"}},
                   {"source": "public", "repository": "https://u:p@git.example.invalid/a/b", "github_app_uuid": None}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.provision(**kw)
        with core.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM actions").fetchone()[0], 0)

    def test_waits_for_owner_secrets_then_deploys(self):
        self.apps[NEW] = observed(NEW, [env_row("TZ", "Europe/Amsterdam")], ["https://site.example.invalid"], "running:healthy")
        rounds = []
        real = lc.stored_secrets

        def stored(app, since):
            rounds.append(1)
            if len(rounds) == 3:
                self.store_secret(NEW, "API_TOKEN", since)
            return real(app, since)
        with patch.object(lc, "stored_secrets", stored):
            job = self.approve(self.provision(secret_keys=["API_TOKEN"]))
        self.assertEqual(job["result"]["outcome"], "deployed_verified", job)
        self.assertGreaterEqual(len(rounds), 3)
        with core.transaction() as db:  # one card for the whole workflow, no follow-up approvals
            self.assertEqual(db.execute("SELECT COUNT(*) FROM actions").fetchone()[0], 1)

    def test_secret_timeout_leaves_app_undeployed(self):
        self.apps[NEW] = observed(NEW, [env_row("TZ", "Europe/Amsterdam")], ["https://site.example.invalid"])
        with patch.object(lc, "SECRET_WAIT", 0):
            job = self.approve(self.provision(secret_keys=["API_TOKEN"]))
        self.assertEqual(job["result"]["outcome"], "awaiting_secrets_timeout")
        self.assertNotIn(("POST", f"/applications/{NEW}/start?force=false"), self.api.writes())

    def test_runtime_and_http_states_are_distinguished(self):
        cases = [("running:unhealthy", "ok", "deployed_unhealthy", 1), ("running:healthy", "unhealthy", "deployed_unhealthy", 1),
                 ("exited", "ok", "deployed_unhealthy", 1),
                 ("running:healthy", "unverified", "deployed_unverified", 1), ("unknown", "ok", "deployed_unverified", 1),
                 ("running:healthy", "responds", "deployed_reachable", 0),
                 ("running:healthy", "ok", "deployed_verified", 0), ("running:unknown", "ok", "deployed_verified", 0),
                 # expected authentication is never a failure; the internal health check verifies the application
                 ("running:healthy", "auth_redirect", "deployed_verified", 0), ("running:healthy", "auth_required", "deployed_verified", 0),
                 ("running:unknown", "auth_redirect", "deployed_reachable", 0), ("running:unknown", "auth_required", "deployed_reachable", 0)]
        for status, http, outcome, want_code in cases:
            with self.subTest(status=status, http=http):
                self.apps[NEW] = observed(NEW, [], ["https://site.example.invalid"], status)
                with patch.object(lc, "probe_domains", lambda host, hosts, addresses=(): {h: http for h in hosts}), patch.object(lc.time, "sleep", lambda s: None):
                    details = {}
                    code, got, text = lc.verify_runtime(details, NEW, "paas-1", ["site.example.invalid"])
                self.assertEqual((got, code), (outcome, want_code), text)
                if http.startswith("auth"):
                    self.assertEqual(details["authentication"], ["site.example.invalid"])
                if got == "deployed_reachable" and http.startswith("auth"):
                    self.assertIn("health_check_enabled", text)
        self.assertEqual(details["application"], "not_verified")

    def test_auth_redirect_classification(self):
        auth = {"id.example.invalid"}
        def probe(**kw):
            return {"health": "redirect", "redirect_present": True, **kw}
        self.assertEqual(lc.reach(probe(redirect_host="id.example.invalid"), auth), "auth_redirect")
        self.assertEqual(lc.reach(probe(redirect_host="site.example.invalid", redirect_auth_path=True), auth), "auth_redirect")
        self.assertEqual(lc.reach(probe(redirect_host="elsewhere.example.invalid"), auth), "responds")
        self.assertEqual(lc.reach(probe(), auth), "responds")
        self.assertEqual(lc.reach({"health": "healthy"}, auth), "ok")
        self.assertEqual(lc.reach({"health": "unknown"}, auth), "unverified")
        with patch.dict(os.environ, {"OIDC_ISSUER": "https://id.example.invalid/application/o/mcp/",
                                     "HOMELAB_AUTH_REDIRECT_HOSTS": "Login.example.invalid, "}):
            self.assertEqual(lc.auth_hosts(), {"id.example.invalid", "login.example.invalid"})

    def test_probe_keeps_only_a_valid_redirect_host(self):
        import diagnostics
        for raw, kept in (("id.example.invalid", "id.example.invalid"), ("bad host/<x>", None)):
            out = json.dumps({"target": "site.example.invalid", "status": "ok", "http_status": 302, "redirect_present": True,
                              "redirect_host": raw, "redirect_auth_path": "yes"})
            with patch.object(diagnostics, "validate_target", lambda t, p: (t, [], [])), \
                    patch.object(diagnostics, "checked_host", lambda h: h), \
                    patch.object(diagnostics, "run", lambda *a, **k: {"exit_code": 0, "output": out}), \
                    patch.object(diagnostics, "status_of", lambda r: "ok"):
                r = diagnostics.probe("paas-1", "site.example.invalid", 443, "http", "https")
            self.assertEqual(r.get("redirect_host"), kept)
            self.assertNotIn("redirect_auth_path", r)

    def test_stale_status_and_late_certificate_are_read_again(self):
        """0.17.2 live finding: the first reading after a deployment can be the old container and HTTPS without a certificate."""
        statuses = iter(["exited:unhealthy", "running:unhealthy", "running:healthy"])
        probes = iter(["unverified", "unhealthy", "unverified", "ok"])
        last = {}

        def observe(uuid, want=None):
            last["status"] = next(statuses, last.get("status"))
            return {**self.observe(APP), "status": last["status"]}

        with patch.object(cac, "observe", observe), \
                patch.object(lc, "probe_domains", lambda host, hosts, addresses=(): {h: next(probes, "ok") for h in hosts}):
            details = {}
            code, outcome, text = lc.verify_runtime(details, NEW, "paas-1", ["site.example.invalid"])
        self.assertEqual((code, outcome), (0, "deployed_verified"), text)
        self.assertEqual(details["verify_attempts"], 4)

    def test_lasting_failure_is_still_reported_after_the_wait(self):
        self.apps[NEW] = observed(NEW, [], ["https://site.example.invalid"], "running:unhealthy")
        with patch.object(lc, "VERIFY_WAIT", 15):
            details = {}
            self.assertEqual(lc.verify_runtime(details, NEW, "paas-1", ["site.example.invalid"])[1], "deployed_unhealthy")
        self.assertEqual(details["verify_attempts"], 3)

    def test_unknown_health_without_domains_is_not_verified(self):
        self.apps[NEW] = observed(NEW, [], [], "running:unknown")
        self.assertEqual(lc.verify_runtime({}, NEW, "paas-1", [])[1], "deployed_unverified")

    def test_saved_settings_that_differ_block_deploy(self):
        self.apps[NEW] = observed(NEW, [env_row("TZ", "Europe/Amsterdam")], ["https://site.example.invalid"], "running:healthy")
        real = self.create
        self.api.routes[("POST", r"/applications/(public|private-github-app|private-deploy-key)")] = (
            lambda body: real(body) and self.saved.update(git_branch="other") or {"uuid": NEW})
        job = self.approve(self.provision())
        self.assertEqual(job["result"]["outcome"], "created_unverified", job)
        self.assertIn("git_branch", job["result"]["output"])
        self.assertNotIn(("POST", f"/applications/{NEW}/start?force=false"), self.api.writes())

    def test_unreadable_setting_is_never_reported_verified(self):
        self.apps[NEW] = observed(NEW, [env_row("TZ", "Europe/Amsterdam")], ["https://site.example.invalid"], "running:healthy")
        real = self.create
        self.api.routes[("POST", r"/applications/(public|private-github-app|private-deploy-key)")] = (
            lambda body: real(body) and self.saved.pop("custom_labels", None) and {"uuid": NEW} or {"uuid": NEW})
        job = self.approve(self.provision(settings={"custom_labels": "dHJhZWZpaw=="}))
        self.assertEqual(job["result"]["outcome"], "deployed_unverified", job)
        self.assertIn("custom_labels", job["result"]["output"])

    def test_coolify_text_rules_are_checked_before_the_card(self):
        """0.17.2 live finding: Coolify 4.7.13 refuses ';' in a description with HTTP 422 after the card."""
        for bad in ("deploy; test", "x" * 256, "<b>", "a#b"):
            with self.subTest(description=bad), self.assertRaises(ValueError):
                self.provision(settings={"description": bad})
        card = self.provision(settings={"description": "Testapp (tijdelijk) voor Ĺuc's acceptatie, v0.17 & co!"})
        self.assertIn("id", card)
        with self.assertRaises(ValueError):
            self.provision(name="ab")

    def test_validation_refusal_is_explained(self):
        self.api.routes[("POST", r"/applications/(public|private-github-app|private-deploy-key)")] = lc.provision.ApiError(422)
        job = self.approve(self.provision())
        self.assertEqual(job["result"]["outcome"], "create_refused")
        self.assertIn("rejected a field value", job["result"]["output"])

    def test_refused_create_reports_nothing_created(self):
        self.api.routes[("POST", r"/applications/(public|private-github-app|private-deploy-key)")] = lc.provision.ApiError(403)
        job = self.approve(self.provision())
        self.assertEqual(job["result"]["outcome"], "create_refused")


class CloneTests(Base):
    def test_clone_adjusts_domains_tasks_and_autodeploy(self):
        self.apps[NEW] = observed(NEW, [], ["https://staging.example.invalid"], "running:healthy")
        card = self.clone()
        self.assertIn("DATABASE_URL", card["script"])
        self.assertIn("uitgeschakeld op de kloon", card["script"])
        job = self.approve(card)
        self.assertEqual(job["result"]["outcome"], "deployed_verified", job)
        patch_body = next(b for m, p, b in self.api.calls if m == "PATCH" and p == "/applications/" + NEW)
        self.assertEqual(patch_body["domains"], "https://staging.example.invalid")
        self.assertFalse(patch_body["is_auto_deploy_enabled"])
        self.assertIn(("PATCH", f"/applications/{NEW}/scheduled-tasks/task0000000000000000000a"), self.api.writes())
        clone_body = next(b for m, p, b in self.api.calls if p.endswith("/clone"))
        self.assertFalse(clone_body["clone_volumes"])

    def test_copied_or_old_secret_is_no_proof_of_replacement(self):
        self.apps[NEW] = observed(NEW, [env_row("DATABASE_URL", hidden=True)], ["https://staging.example.invalid"], "running:healthy")
        self.store_secret(NEW, "DATABASE_URL", int(time.time()) - 3600)  # stored before this job
        with patch.object(lc, "SECRET_WAIT", 0):
            job = self.approve(self.clone(secret_keys=["DATABASE_URL"]))
        self.assertEqual(job["result"]["outcome"], "awaiting_secrets_timeout", job)
        self.assertNotIn(("POST", f"/applications/{NEW}/start?force=false"), self.api.writes())

    def test_clone_verifies_placement_and_tasks(self):
        self.apps[NEW] = observed(NEW, [], ["https://staging.example.invalid"], "running:healthy")
        self.apps[NEW]["destination_uuid"] = "otherdest000000000000000"
        job = self.approve(self.clone())
        self.assertEqual(job["result"]["outcome"], "created_unverified", job)
        self.assertIn("placement", job["result"]["output"])

    def test_clone_needs_domains_and_refuses_own_app_and_shared_domain(self):
        with self.assertRaises(ValueError):
            self.clone(domains=None)
        with self.assertRaises(ValueError):
            self.clone(domains=["https://taken.example.invalid"])
        with patch.dict(os.environ, {"PUBLIC_URL": "https://web.example.invalid"}), self.assertRaises(ValueError):
            self.clone()

    def test_source_changed_after_card_blocks_clone(self):
        """v0.17.1: the source is re-read against the approved card before anything is created."""
        app_route = ("GET", r"/applications/" + APP)
        storage_route = ("GET", r"/applications/[a-z0-9]+/storages")
        changes = {
            "branch": lambda: self.api.routes.update({app_route: {**self.api.routes[app_route], "git_branch": "dev"}}),
            "repository": lambda: self.api.routes.update({app_route: {**self.api.routes[app_route],
                                                                      "git_repository": "https://git.example.invalid/example/other"}}),
            "domains": lambda: self.apps[APP].update(domains=["https://web2.example.invalid"]),
            "tasks": lambda: self.tasks[APP].append({"uuid": "task0000000000000000000b", "name": "x", "frequency": "@hourly", "enabled": True}),
            "volumes": lambda: self.api.routes.update({storage_route: {"persistent_storages": [], "file_storages": []}}),
            "data keys": lambda: self.apps[APP]["env"].append(env_row("REDIS_URL", hidden=True)),
        }
        for what, change in changes.items():
            with self.subTest(what=what):
                routes, apps, tasks = dict(self.api.routes), json.loads(json.dumps(self.apps)), json.loads(json.dumps(self.tasks))
                card = self.clone()
                change()
                self.api.calls.clear()
                job = self.approve(card)
                self.assertEqual(job["result"]["outcome"], "blocked_scope_changed", job)
                self.assertEqual(self.api.writes(), [])
                self.api.routes, self.apps, self.tasks = routes, apps, tasks

    def test_clone_card_names_the_target_environment(self):
        card = self.clone(environment_uuid=TARGET["environment_uuid"])
        self.assertIn("Verplaatsen naar omgeving: production", card["script"])

    def test_saved_domain_mismatch_blocks_deploy(self):
        self.apps[NEW] = observed(NEW, [], ["https://web.example.invalid"])
        job = self.approve(self.clone())
        self.assertEqual(job["result"]["outcome"], "created_unverified")
        self.assertNotIn(("POST", f"/applications/{NEW}/start?force=false"), self.api.writes())


class DnsTests(Base):
    HOST = "web.example.invalid"

    def setUp(self):
        super().setUp()
        self.api.routes[("POST", r"/applications/" + APP + "/dns")] = self.create_record
        self.enterContext(patch.object(coolify_dns, "routed_to_app", lambda *a: True))
        self.enterContext(patch.object(coolify_dns, "READBACK_WAIT", 0))
        self.enterContext(patch.object(coolify_dns, "VERIFY_WAIT", 0))

    def exists(self):
        self.records = [{"uuid": "r", "hostname": self.HOST, "type": "A", "address": HERE, "owned": True}]
        self.dns[self.HOST] = {"status": "own", "addresses": [HERE]}

    def create_record(self, body):
        self.exists()
        return {"record": self.records[0]}

    def test_new_record_over_a_wildcard_is_one_card(self):
        card = lc.prepare_dns(APP, self.HOST)
        self.assertEqual(self.api.writes(), [])
        for line in ("Zone: example.invalid", "Naam: " + self.HOST, "Type: A", "Doel: " + HERE, "Proxystatus: DNS only", "alleen de wildcard"):
            self.assertIn(line, card["script"])
        self.assertEqual(core.risk_for(card), "change / create public DNS record")
        job = self.approve(card)
        self.assertEqual(job["result"]["outcome"], "created_verified", job)
        self.assertEqual([c for c in self.api.calls if c[0] != "GET"], [("POST", f"/applications/{APP}/dns", {
            "hostname": self.HOST, "integration_token_uuid": DNSTOKEN, "address": HERE})])

    def test_refusals_create_no_card(self):
        cases = {"already has its own record to": lambda: self.exists(),
                 "Conflict": lambda: self.dns.update({self.HOST: {"status": "own", "addresses": [ELSEWHERE]}}),
                 "could not be read": lambda: self.dns.update({self.HOST: {"status": "unknown"}}),
                 "Zone refused": lambda: setattr(self, "zones", False),
                 "no public address": lambda: (setattr(self, "zones", True), setattr(self, "default_address", None))}
        for text, change in cases.items():
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, text):
                change()
                lc.prepare_dns(APP, self.HOST)
        for name in ("other.example.invalid", "*.example.invalid", None):
            with self.subTest(name=name), self.assertRaises(ValueError):
                lc.prepare_dns(APP, name)
        self.assertEqual(self.api.writes(), [])

    def test_conflict_and_refusal_at_execution_change_nothing(self):
        for status, outcome in ((409, "conflict"), (400, "refused"), (403, "refused"), (423, "refused")):
            with self.subTest(status=status):
                self.api.routes[("POST", r"/applications/" + APP + "/dns")] = lc.provision.ApiError(status)
                self.assertEqual(self.approve(lc.prepare_dns(APP, self.HOST))["result"]["outcome"], outcome)

    def test_record_that_appears_after_the_card_blocks(self):
        card = lc.prepare_dns(APP, self.HOST)
        self.dns[self.HOST] = {"status": "own", "addresses": [ELSEWHERE]}
        self.assertEqual(self.approve(card)["result"]["outcome"], "blocked_preflight")
        self.assertEqual(self.api.writes(), [])

    def test_timeout_reads_back_and_never_sends_again(self):
        def landed(body):
            self.exists()
            raise lc.provision.ApiError()
        for route, outcome in ((lc.provision.ApiError(), "outcome_unknown"), (landed, "created_verified")):
            with self.subTest(outcome=outcome):
                self.api.calls.clear()
                self.api.routes[("POST", r"/applications/" + APP + "/dns")] = route
                job = self.approve(lc.prepare_dns(APP, self.HOST))
                self.assertEqual(job["result"]["outcome"], outcome, job)
                self.assertEqual(len(self.api.writes()), 1)

    def test_timeout_is_not_confirmed_by_a_wildcard_to_this_server(self):
        self.dns[self.HOST] = {"addresses": [HERE]}
        self.api.routes[("POST", r"/applications/" + APP + "/dns")] = lc.provision.ApiError()
        self.assertEqual(self.approve(lc.prepare_dns(APP, self.HOST))["result"]["outcome"], "outcome_unknown")

    def test_http_200_without_a_route_to_the_app_is_not_verified(self):
        with patch.object(coolify_dns, "routed_to_app", lambda *a: False):
            self.assertEqual(self.approve(lc.prepare_dns(APP, self.HOST))["result"]["outcome"], "created_app_unverified")

    def test_proxied_record_needs_the_same_page_as_this_server(self):
        import diagnostics
        self.proxied = True
        def create(body):
            self.create_record(body)
            self.dns[self.HOST] = {"status": "own", "addresses": [ELSEWHERE]}
            return {"record": self.records[0]}
        self.api.routes[("POST", r"/applications/" + APP + "/dns")] = create
        for same, outcome in ((True, "created_verified"), (False, "created_app_unverified")):
            with self.subTest(same=same), patch.object(diagnostics, "same_page", lambda *a: same):
                self.dns.clear()
                self.records = []
                card = lc.prepare_dns(APP, self.HOST)
                self.assertIn("Proxystatus: proxied (oranje wolk)", card["script"])
                self.assertEqual(self.approve(card)["result"]["outcome"], outcome)

    def test_provision_and_clone_cards_warn(self):
        self.assertIn("LET OP DNS site.example.invalid: geen eigen record, alleen de wildcard", self.provision()["script"])
        self.dns["staging.example.invalid"] = {"status": "none", "addresses": []}
        self.automatic = True
        self.assertIn("Coolify maakt zelf een record aan", self.clone()["script"])
        self.dns["staging2.example.invalid"] = {"status": "own", "addresses": [HERE]}
        script = self.clone(name="web-two", domains=["https://staging2.example.invalid"])["script"]
        self.assertIn("DNS staging2.example.invalid: eigen record", script)
        self.assertNotIn("LET OP DNS", script)

    def test_wildcard_answer_never_verifies_a_deployment(self):
        """Live finding 2026-12-22: another server answered HTTP 200 through a wildcard for a new app."""
        import diagnostics
        probe = {"health": "healthy", "connected_address": "8.8.8.8"}
        with patch.object(diagnostics, "http_probe", lambda *a: probe):
            for seen, addresses, want in (({}, {HERE}, "wildcard_dns"), ({"status": "own", "addresses": [HERE]}, {HERE}, "stale_dns"),
                                          ({"status": "own"}, {HERE}, "ok"), ({}, set(), "ok"), ({}, {"8.8.8.8"}, "ok")):
                with self.subTest(want=want, seen=seen, addresses=addresses):
                    self.dns[self.HOST] = seen
                    self.assertEqual(REAL_PROBE_DOMAINS("paas-1", [self.HOST], addresses), {self.HOST: want})
        for http in ("wildcard_dns", "stale_dns"):
            with patch.object(lc, "probe_domains", lambda host, hosts, addresses=(): {h: http for h in hosts}):
                self.assertEqual(lc.verify_runtime({}, APP, "paas-1", [self.HOST])[:2], (1, "deployed_unverified"))


class DnsObserveTests(unittest.TestCase):
    """observe() against a small zone with wildcard semantics (RFC 4592)."""
    def ask(self, name, servers):
        zone = {"own.example.invalid": [ELSEWHERE], "text.example.invalid": []}
        if name in zone:
            return True, zone[name], []
        if any(name.endswith("." + known) for known in zone) or name.endswith(".bare.invalid"):
            return False, [], []
        return True, [ELSEWHERE], []

    def test_same_addresses_own_record_or_wildcard(self):
        with patch.object(coolify_dns, "_nameservers", lambda h: ("example.invalid", ["192.0.2.53"])), \
                patch.object(coolify_dns, "_ask", self.ask):
            for name, want in (("own.example.invalid", "own"), ("new.example.invalid", "wildcard"), ("a.new.example.invalid", "wildcard"),
                               ("text.example.invalid", "no_address"), ("x.bare.invalid", "none")):
                with self.subTest(name=name):
                    self.assertEqual(coolify_dns.observe(name)["status"], want)
        with patch.object(coolify_dns, "_nameservers", side_effect=OSError):
            self.assertEqual(coolify_dns.observe("own.example.invalid")["status"], "unknown")


class DeleteTests(Base):
    def test_delete_keeps_data_by_default_and_sends_every_flag(self):
        card = lc.prepare_delete(APP, False, False, True, True, False)
        self.assertEqual(core.risk_for(card), "destructive / delete Coolify application")
        job = self.approve(card)
        self.assertEqual(job["result"]["outcome"], "deleted_verified", job)
        path = next(p for m, p in self.api.writes() if m == "DELETE")
        self.assertIn("delete_volumes=false", path)
        self.assertIn("delete_backups=false", path)
        self.assertIn("docker_cleanup=false", path)
        self.assertIn("delete_configurations=true", path)

    def test_delete_checks_containers_routing_and_kept_volumes(self):
        job = self.approve(lc.prepare_delete(APP, False, False, True, True, False))
        checks = job["result"]["verification"]["checks"]
        self.assertEqual(checks, {"api_gone": True, "containers_gone": True, "routing_gone": True,
                                  "volumes_as_agreed": True, "local_backups_kept": True})

    def test_kept_volume_that_disappears_is_not_verified(self):
        real = self.mark_deleted
        self.api.routes[("DELETE", r"/applications/" + APP + r"\?.*")] = lambda body: (self.volumes.clear(), real(body))[1]
        with patch.object(lc, "DELETE_WAIT", 0):
            job = self.approve(lc.prepare_delete(APP, False, False, True, True, False))
        self.assertEqual(job["result"]["outcome"], "delete_unconfirmed", job)
        self.assertIn("volumes_as_agreed", job["result"]["output"])

    def test_data_delete_needs_verified_backup(self):
        with self.assertRaises(ValueError):
            lc.prepare_delete(APP, True, False, True, True, False)
        import app_routines
        now = int(time.time())
        with core.transaction() as db:
            app_routines.tables(db)
            db.execute("INSERT INTO app_routines VALUES (?,?,?,?,?,?,?,?)", ("b1", APP, "paas-1", "backup", None, now, None, '{"ok": true}'))
            db.execute("INSERT INTO app_routines VALUES (?,?,?,?,?,?,?,?)", ("v1", APP, "paas-1", "verify", None, now, "b1", '{"ok": true}'))
        card = lc.prepare_delete(APP, True, False, True, True, False)
        self.assertEqual(core.risk_for(card), "high / delete Coolify application and its data")
        self.assertIn("b1", card["script"])

    def test_refuses_own_app_and_running_deployment(self):
        with patch.dict(os.environ, {"PUBLIC_URL": "https://web.example.invalid"}), self.assertRaises(ValueError):
            lc.prepare_delete(APP, False, False, True, True, False)
        self.deploys.return_value = {"items": [{"deployment_state": "running"}]}
        with self.assertRaises(ValueError):
            lc.prepare_delete(APP, False, False, True, True, False)

    def test_delete_rechecks_domains_volumes_and_approved_backup(self):
        """v0.17.1: domains, volumes, tasks and the approved backup are compared again before the delete."""
        import app_routines
        now = int(time.time())

        def backup(rid):
            with core.transaction() as db:
                app_routines.tables(db)
                db.execute("INSERT INTO app_routines VALUES (?,?,?,?,?,?,?,?)", (rid, APP, "paas-1", "backup", None, now, None, '{"ok": true}'))
                db.execute("INSERT INTO app_routines VALUES (?,?,?,?,?,?,?,?)", ("v" + rid, APP, "paas-1", "verify", None, now, rid, '{"ok": true}'))

        def drop_backup():
            with core.transaction() as db:
                db.execute("DELETE FROM app_routines WHERE id IN ('b1','vb1')")
            backup("b2")  # a newer backup is not the one the owner approved

        storage_route = ("GET", r"/applications/[a-z0-9]+/storages")
        changes = {
            "domains": lambda: self.apps[APP].update(domains=["https://web2.example.invalid"]),
            "volumes": lambda: self.api.routes.update({storage_route: {"persistent_storages": [{"name": "more", "mount_path": "/m"}],
                                                                        "file_storages": []}}),
            "tasks": lambda: self.tasks[APP].clear(),
            "backup": drop_backup,
        }
        for what, change in changes.items():
            with self.subTest(what=what):
                routes, apps, tasks = dict(self.api.routes), json.loads(json.dumps(self.apps)), json.loads(json.dumps(self.tasks))
                with core.transaction() as db:
                    app_routines.tables(db)
                    db.execute("DELETE FROM app_routines")
                backup("b1")
                card = lc.prepare_delete(APP, True, False, True, True, False)
                change()
                job = self.approve(card)
                self.assertEqual(job["result"]["outcome"], "blocked_scope_changed", job)
                self.assertNotIn("DELETE", [m for m, _ in self.api.writes()])
                self.api.routes, self.apps, self.tasks = routes, apps, tasks

    def test_status_change_alone_does_not_block_delete(self):
        card = lc.prepare_delete(APP, False, False, True, True, False)
        self.apps[APP]["status"] = "exited"
        self.assertEqual(self.approve(card)["result"]["outcome"], "deleted_verified")

    def test_missing_delete_permission_is_explained(self):
        self.api.routes[("DELETE", r"/applications/" + APP + r"\?.*")] = lc.provision.ApiError(403)
        job = self.approve(lc.prepare_delete(APP, False, False, True, True, False))
        self.assertEqual(job["result"]["outcome"], "delete_refused")
        self.assertIn("delete", job["result"]["output"])


class ConfigureSettingsTests(Base):
    def test_settings_card_flags_security_fields_and_verifies(self):
        saved = {"uuid": APP, "fqdn": "https://web.example.invalid", "custom_docker_run_options": None}
        self.api.routes[("GET", r"/applications/" + APP)] = lambda body: dict(saved)
        self.api.routes[("PATCH", r"/applications/" + APP)] = lambda body: saved.update(body) or {"uuid": APP}
        card = cac.prepare(APP, settings={"custom_docker_run_options": "--init"})
        self.assertIn("beveiligingsrelevant", card["script"])
        self.assertEqual(self.api.writes(), [])
        job = self.approve(card)
        self.assertEqual(job["result"]["outcome"], "configured_verified", job)
        self.assertEqual(saved["custom_docker_run_options"], "--init")

    def test_unreadable_setting_is_never_configured_or_deployed_verified(self):
        """v0.17.1: a requested setting Coolify does not return blocks *_verified."""
        saved = {"uuid": APP, "fqdn": "https://web.example.invalid"}
        self.api.routes[("GET", r"/applications/" + APP)] = lambda body: dict(saved)
        self.api.routes[("PATCH", r"/applications/" + APP)] = lambda body: {"uuid": APP}  # field never read back
        self.api.routes[("POST", r"/applications/" + APP + r"/start\?force=false")] = {"deployment_uuid": "dep00000000000000000000a"}
        job = self.approve(cac.prepare(APP, settings={"custom_docker_run_options": "--init"}))
        self.assertEqual(job["result"]["outcome"], "configured_unverified", job)
        self.assertIn("custom_docker_run_options", job["result"]["output"])
        job = self.approve(cac.prepare(APP, settings={"custom_docker_run_options": "--init"}, redeploy=True))
        self.assertEqual(job["result"]["outcome"], "deployed_unverified", job)

    def test_own_app_domains_must_keep_server_host(self):
        with patch.dict(os.environ, {"PUBLIC_URL": "https://web.example.invalid"}), self.assertRaises(ValueError):
            cac.prepare(APP, settings={"domains": "https://other.example.invalid"})


if __name__ == "__main__":
    unittest.main()
