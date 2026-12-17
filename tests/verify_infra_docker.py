"""Disposable CI Docker CLI projection contract; never use on production hosts."""
import json
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import infra_ops as infra

def docker(*args):
    return subprocess.check_output(["docker",*args],text=True,timeout=30).strip()

def projected(result,projection_factory):
    """Mirror core.run: feed the fixture stdout through the production projection."""
    if not projection_factory: return result
    projection=projection_factory()
    projection.feed(result["output"].encode(),final=True)
    return {**result,**projection.result(result["exit_code"]==0)}

def verify(image):
    network_name="infra-ci-"+uuid.uuid4().hex[:12]
    network=None
    container=None
    with tempfile.TemporaryDirectory() as directory:
        try:
            network=docker("network","create","--internal",network_name)
            container=docker("run","-d","--network",network_name,
                             "--label","com.docker.compose.project=ci-project",
                             "--label","com.docker.compose.service=ci-service",
                             "--mount","type=bind,source="+directory+",target=/fixture,readonly",
                             "--entrypoint","python",image,"-c","import time;time.sleep(90)")
            def local_read(host,args,projection_factory=None):
                assert host=="paas-1"
                if args==["docker","ps","-aq","--no-trunc"]:
                    return projected({"exit_code":0,"output":container,"elevated":False},projection_factory)
                assert args[:3] in (["docker","container","inspect"],["docker","image","inspect"],["docker","network","ls"])
                p=subprocess.run(args,capture_output=True,text=True,timeout=30)
                return projected({"exit_code":p.returncode,"output":p.stdout or p.stderr,"elevated":False},projection_factory)
            with patch.object(infra.diagnostics,"docker_read",side_effect=local_read):
                row=infra.docker_inventory("paas-1")["items"][0]
                assert row["id"]==container and row["project"]=="ci-project" and row["component"]=="ci-service"
                assert row["state"]=="running",row["state"]
                assert [directory,"/fixture","bind"] in row["_mounts"]
                assert [network_name,network] in row["_networks"],row["_networks"]
                networks=infra.network_inventory("paas-1",[row])
                assert networks["status"]=="ok",networks
                assert {"network_id":network,"driver":"bridge","scope":"local"} in networks["items"],networks
                result=infra.image_inventory("paas-1",[row])
                assert result["items"][0]["image_id"]==row["image_id"]
                docker("stop","-t","1",container)
                stopped=infra.docker_inventory("paas-1")["items"][0]
                assert stopped["state"]=="exited",stopped["state"]
            print("Actual Docker projections verified for running/stopped container, mount, network and image ID.")
        finally:
            if container:
                docker("rm","-f",container)
            if network:
                docker("network","rm",network)

def verify_swarm(image):
    # Only on disposable CI runner, never join/leave an existing cluster.
    if os.environ.get("CI")!="true" or os.environ.get("GITHUB_ACTIONS")!="true":
        raise RuntimeError("Swarm fixture is restricted to disposable GitHub CI")
    def local_read(host,args,projection_factory=None):
        assert host=="paas-1"
        assert args[:2]==["docker","info"] or args[:3] in (["docker","node","ls"],["docker","service","ls"],["docker","service","inspect"],["docker","network","ls"])
        p=subprocess.run(args,capture_output=True,text=True,timeout=30)
        # These are disposable fixture projections, safe to print for debugging.
        print("Swarm fixture projection",args[:3],p.returncode,p.stdout or p.stderr)
        return projected({"exit_code":p.returncode,"output":p.stdout or p.stderr,"elevated":False},projection_factory)
    with patch.object(infra.diagnostics,"docker_read",side_effect=local_read):
        initial=infra.swarm_inventory("paas-1")
        assert initial["state"]=="inactive",initial
        initialized=False
        service=None
        overlay=None
        try:
            docker("swarm","init","--advertise-addr","127.0.0.1","--listen-addr","127.0.0.1:2377")
            initialized=True
            overlay=docker("network","create","--driver","overlay","--attachable","infra-ci-overlay")
            result=infra.network_inventory("paas-1",[{"_networks":[["infra-ci-overlay",overlay]]}])
            assert result["status"]=="ok",result
            assert {"network_id":overlay,"driver":"overlay","scope":"swarm"} in result["items"],result
            service=docker("service","create","--name","infra-ci-test","--replicas","0","--detach","--no-resolve-image",image)
            result=infra.swarm_inventory("paas-1")
            assert result["status"]=="ok" and result["manager"],result
            assert any(x["id"]==service and x["name"]=="infra-ci-test" for x in result["items"]),result
            assert any(x["id"]==result["node_id"] for x in result["nodes"]),result
            print("Actual Docker Swarm manager projections verified on disposable CI.")
        finally:
            try:
                if service and infra.SWARM_ID.fullmatch(service): docker("service","rm",service)
            finally:
                try:
                    if overlay: docker("network","rm",overlay)
                finally:
                    if initialized: docker("swarm","leave","--force")

if __name__=="__main__":
    verify(sys.argv[1])
    verify_swarm(sys.argv[1])
