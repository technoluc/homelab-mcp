"""Real Docker lifecycle / workflow integration on disposable GitHub CI only.

The approval capability and SSH transport are test fixtures, never live owner
approval or production SSH. Real local Docker calls are limited to one newly
created fixture; no host configuration, existing containers or networks change.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

HOST="node-a"
IMAGE="homelab-mcp:ci"
ID=re.compile(r"[0-9a-f]{64}\Z")


def docker(*args):
    env={k:v for k,v in os.environ.items() if k not in
         ("DOCKER_HOST","DOCKER_CONTEXT","DOCKER_TLS_VERIFY","DOCKER_CERT_PATH")}
    return subprocess.run(["docker","--host","unix:///var/run/docker.sock",*args],
                          env=env,capture_output=True,text=True,timeout=30,check=False)


def checked(*args):
    result=docker(*args)
    if result.returncode:
        raise RuntimeError("Disposable Docker fixture command failed: "+args[0])
    return result.stdout.strip()


def expect_error(fn,kind=ValueError):
    try:
        fn()
    except kind as exc:
        return exc
    raise AssertionError("Expected operation to be refused")


def verify():
    if os.environ.get("CI")!="true" or os.environ.get("GITHUB_ACTIONS")!="true":
        raise RuntimeError("Restricted to disposable GitHub CI")
    import core
    import workflow_ops as w
    image_id=checked("image","inspect","--format","{{.Id}}",IMAGE)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}",image_id):
        raise RuntimeError("Unverified CI image")
    fixture=None
    with tempfile.TemporaryDirectory() as folder:
        try:
            created=checked("create","--name","homelab-ci-lifecycle-"+uuid.uuid4().hex,
                            "--network","none","--read-only","--cap-drop","ALL",
                            "--security-opt","no-new-privileges","--stop-timeout","1",
                            "--label","homelab.mcp.fixture=ci-lifecycle",
                            "--entrypoint","python",image_id,"-c","import time;time.sleep(120)")
            if not ID.fullmatch(created):
                raise RuntimeError("Unverified disposable container ID")
            fixture=created
            mutations=[]
            def current():
                return json.loads(checked("inspect","--format","{{json .State}}",fixture))
            def fixture_transport(host,args,*,elevate=False,timeout=30):
                # No shell, SSH, arbitrary Docker args or other target.
                assert host==HOST and not elevate
                assert args==["docker","inspect","--format","{{.Id}}",fixture] or (
                    len(args)==3 and args[0]=="docker" and args[1] in ("start","restart","stop")
                    and args[2]==fixture), "Unexpected fixture command"
                if args[1]!="inspect":
                    mutations.append(args[1])
                p=docker(*args[1:])
                return {"exit_code":p.returncode,"output":p.stdout or p.stderr,"truncated":False}
            def plan(operations):
                return w.open_task(str(uuid.uuid4()),"diagnostic",[
                    {"key":op,"host":HOST,"operation":"container:"+op,"target":fixture}
                    for op in operations])["workflow_id"]
            with patch.object(core,"DATA",Path(folder)), \
                 patch.object(core,"HOSTS",{HOST:"fixture.invalid"}), \
                 patch.dict(os.environ,{"OIDC_ISSUER":"https://ci.invalid","OIDC_OWNER_SUB":"ci-fixture"}), \
                 patch.object(core,"_run",side_effect=fixture_transport):
                assert current()["Status"]=="created"
                rejected=plan(["start"])
                action=core.prepare(HOST,fixture,"start",rejected,"start")
                assert not core.worker_once() and mutations==[]
                nonce=core.issue_card(action)
                assert core.ui_decide(action["id"],nonce,"reject")["state"]=="rejected"
                assert not core.worker_once() and mutations==[]
                assert w.status(rejected)["state"]=="blocked"
                expect_error(lambda:core.prepare(HOST,fixture,"start",rejected,"start"),w.ExistingAction)
                assert current()["Status"]=="created"

                workflow=plan(["start","restart","stop"])
                expect_error(lambda:core.prepare(HOST,fixture,"stop",workflow,"stop"))
                expect_error(lambda:core.prepare(HOST,"0"*64,"start",workflow,"start"))
                previous_start=None
                for index,op in enumerate(("start","restart","stop")):
                    action=core.prepare(HOST,fixture,op,workflow,op)
                    recovered=expect_error(lambda:core.prepare(HOST,fixture,op,workflow,op),w.ExistingAction)
                    assert recovered.action_id==action["id"]
                    assert core.job_status(action["id"])["state"]=="pending"
                    assert not core.worker_once() and len(mutations)==index
                    nonce=core.issue_card(action)
                    assert core.ui_decide(action["id"],nonce,"approve",False)["state"]=="queued"
                    expect_error(lambda:core.ui_decide(action["id"],nonce,"approve",False))
                    assert core.worker_once()
                    job=core.job_status(action["id"])
                    assert job["state"]=="succeeded" and job["result"]["exit_code"]==0,job["state"]
                    assert not core.worker_once() and len(mutations)==index+1
                    state=current()
                    assert state["Status"]==("exited" if op=="stop" else "running"),state["Status"]
                    if op=="restart":
                        assert state["StartedAt"]!=previous_start,"Restart was not independently observed"
                    previous_start=state["StartedAt"]
                assert mutations==["start","restart","stop"]
                final=w.status(workflow)
                assert final["state"]=="complete" and not final["can_prepare"]
                assert all(step["state"]=="succeeded" for step in final["steps"])
                with core.transaction() as db:
                    assert db.execute("SELECT count(*) FROM actions").fetchone()[0]==4
            print("Disposable CI Docker lifecycle verified: rejection, immutable scope, distinct approvals, start/restart/stop, no replay, final state and exact action count.")
        finally:
            if fixture is not None:
                checked("rm","-f",fixture)


if __name__=="__main__":
    verify()
