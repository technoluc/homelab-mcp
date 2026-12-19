"""Opt-in fixed read-only Proxmox API inventory. No generic API client is exposed."""
import http.client
import performance_ops
import json
import os
import re
import socket
import ssl
import time
from urllib.parse import urlencode
from concurrent.futures import ThreadPoolExecutor

from topology_ops import NODES, GUESTS
from inventory_secrets import read_secret

# Fixed topology slots: configuration can select only one known endpoint per slot.
# No model-provided URLs, paths, TLS identities or credentials.
SLOTS=("1","2")
PATHS=("/api2/json/cluster/status","/api2/json/cluster/resources?type=vm")
MAX_BODY=1_000_000
MAX_ROWS=256
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
DNS=re.compile(r"(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
TOKEN_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}@pve![A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
TOKEN_SECRET=re.compile(r"[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}\Z")

def safe_name(v):
    return v if isinstance(v,str) and NAME.fullmatch(v) else None

def ssh_nodes(slot):
    import core
    return [name for name,_,cluster in core.PVE_NODES if cluster=="historical-cluster-"+slot]

def config(slot):
    """Default transport: root SSH to the nodes (pvesh), not API tokens.
    The token transport stays only for an explicit PVE_CLUSTER_<n>_TRANSPORT=api."""
    if slot not in SLOTS: raise ValueError("unknown_cluster_slot")
    p="PVE_CLUSTER_"+slot+"_"
    # The enable flag stays the owner's switch for any Proxmox access.
    enabled=os.getenv(p+"ENABLED","false")
    if enabled=="false": return None
    if enabled!="true": raise ValueError("invalid_enable_setting")
    if os.getenv(p+"TRANSPORT","ssh")!="api":
        nodes=ssh_nodes(slot)
        if not nodes: return None
        name=os.getenv(p+"EXPECTED_NAME","")
        return {"transport":"ssh","node":nodes[0],"nodes":nodes,"name":name if safe_name(name) else None,"token_id":"root@pam"}
    return api_config(slot)

def api_config(slot):
    p="PVE_CLUSTER_"+slot+"_"
    # Explicit activation; empty/default settings perform no network requests.
    enabled=os.getenv(p+"ENABLED","false")
    if enabled=="false": return None
    if enabled!="true": raise ValueError("invalid_enable_setting")
    node=os.getenv(p+"NODE","")
    addresses={n:a for n,a,c in NODES if c=="historical-cluster-"+slot}
    if node not in addresses: raise ValueError("invalid_configured_node")
    name=os.getenv(p+"EXPECTED_NAME","")
    tls_name=os.getenv(p+"TLS_NAME","")
    token_id=os.getenv(p+"TOKEN_ID","")
    mode=os.getenv(p+"CA_MODE","system")
    if not safe_name(name) or not DNS.fullmatch(tls_name):
        raise ValueError("invalid_cluster_or_tls_name")
    if not TOKEN_ID.fullmatch(token_id) or token_id.split("@",1)[0].lower()=="root":
        raise ValueError("invalid_dedicated_token_configuration")
    if mode not in ("system","cluster"): raise ValueError("invalid_ca_mode")
    secret=read_secret(os.getenv(p+"SECRET_SOURCE","env"),p+"TOKEN_SECRET","pve-cluster-"+slot+".token")
    if not TOKEN_SECRET.fullmatch(secret):
        raise ValueError("invalid_dedicated_token_configuration")
    return {"node":node,"address":addresses[node],"name":name,"tls_name":tls_name,
            "token_id":token_id,"secret":secret,
            "ca_file":"/run/secrets/pve-cluster-"+slot+"-ca.pem" if mode=="cluster" else None}

class FixedTLSConnection(http.client.HTTPSConnection):
    """Connect only to the selected pinned address, verify the configured TLS name."""
    def __init__(self,c,context):
        super().__init__(c["tls_name"],port=8006,timeout=5,context=context)
        self.address=c["address"]
    def connect(self):
        raw=socket.create_connection((self.address,8006),timeout=self.timeout)
        try:
            self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:
            raw.close()
            raise

SSH_GET=(re.compile(r"/api2/json/cluster/status\Z"),re.compile(r"/api2/json/cluster/resources\?type=vm\Z"),
         re.compile(r"/api2/json/nodes/[A-Za-z0-9][A-Za-z0-9_.-]{0,62}/(?:status|rrddata\?timeframe=hour&cf=AVERAGE)\Z"),
         re.compile(r"/api2/json/nodes/[A-Za-z0-9][A-Za-z0-9_.-]{0,62}/(?:qemu|lxc)/[0-9]{3,9}/(?:config(?:\?current=1)?|status/current)\Z"),
         re.compile(r"/api2/json/nodes/[A-Za-z0-9][A-Za-z0-9_.-]{0,62}/tasks/UPID%3A[A-Za-z0-9%._@!-]{1,240}/status\Z"),
         # QEMU guest agent: fixed read-only endpoints only (no file-read, exec or user list).
         re.compile(r"/api2/json/nodes/[A-Za-z0-9][A-Za-z0-9_.-]{0,62}/qemu/[0-9]{3,9}/agent/(?:info|get-osinfo|get-host-name|network-get-interfaces|get-fsinfo|get-time|get-timezone|get-vcpus)\Z"),
         # Status of a fixed diagnostic profile started by qga_exec_args (read-only poll).
         re.compile(r"/api2/json/nodes/[A-Za-z0-9][A-Za-z0-9_.-]{0,62}/qemu/[0-9]{3,9}/agent/exec-status\?pid=[0-9]{1,9}\Z"))
# QEMU guest agent exec: only these exact read-only argv shapes (NUL-joined), composed by
# proxmox_guest. No shell, no options or paths from callers; scalars are pre-validated there.
_UNIT=r"[A-Za-z0-9@_][A-Za-z0-9@._-]{0,127}\.(?:service|socket|timer)"
QGA_EXEC=tuple(re.compile(x.replace(" ","\x00")+r"\Z") for x in (
    r"systemctl --failed --no-legend --plain --no-pager",
    r"systemctl show "+_UNIT+r" -p ActiveState,SubState,Result,ExecMainStatus,NRestarts --no-pager",
    r"systemctl is-active "+_UNIT,
    r"ss -Hltnu",
    r"cat /proc/loadavg /proc/meminfo",
    r"journalctl -u "+_UNIT+r" -n (?:[1-9]|[1-9][0-9]|1[0-9][0-9]|200) -o short-iso --no-pager",
    r"cat /etc/ssh/ssh_host_ed25519_key\.pub",
    r"cat /etc/ssh/ssh_host_ed25519_key\.pub /proc/sys/kernel/random/boot_id",
    r"ss -Htn state established",
    r"pgrep -af mcp-proof-"))
# Card-bound guest actions (proxmox_guest_action). Only qga_action builds these; qga_exec
# and the read-only diagnostic profiles can never produce them.
QGA_ACTION=tuple(re.compile(x.replace(" ","\x00")+r"\Z") for x in (
    r"systemctl restart (?!qemu-g)[A-Za-z0-9@_][A-Za-z0-9@._-]{0,127}\.service",))
# Onboarding (onboarding.py): fixed scripts, one validated user name, the key line or tag on stdin.
ONBOARD_USER=r"(?!root\Z)[a-z_][a-z0-9_-]{0,31}"
# Root only resolves the user and refuses uid 0; every file operation runs as that user
# (runuser), so a symlinked or swapped ~/.ssh can only ever touch the user's own files.
ONBOARD_INSTALL=r"""set -eu
u=$1
e=$(getent passwd "$u") || { echo NO_USER; exit 3; }
uid=$(printf %s "$e" | cut -d: -f3); h=$(printf %s "$e" | cut -d: -f6)
if [ -z "$uid" ] || [ "$uid" = 0 ] || [ -z "$h" ] || [ ! -d "$h" ]; then echo NO_USER; exit 3; fi
IFS= read -r line
case $line in "restrict ssh-ed25519 "*" homelab-mcp-onboard:"*) ;; *) echo BAD_KEY; exit 3;; esac
exec runuser -u "$u" -- sh -c 'set -eu; umask 077; d=$1/.ssh; f=$d/authorized_keys
if [ -L "$d" ] || [ -L "$f" ]; then echo UNSAFE; exit 3; fi
[ -d "$d" ] || mkdir "$d"; chmod 700 "$d"
[ -e "$f" ] || : > "$f"; chmod 600 "$f"
grep -qxF -- "$2" "$f" || printf "%s\n" "$2" >> "$f"
echo INSTALLED' sh "$h" "$line"
"""
ONBOARD_REVOKE=r"""set -eu
u=$1
e=$(getent passwd "$u") || { echo NO_USER; exit 3; }
uid=$(printf %s "$e" | cut -d: -f3); h=$(printf %s "$e" | cut -d: -f6)
if [ -z "$uid" ] || [ "$uid" = 0 ] || [ -z "$h" ]; then echo NO_USER; exit 3; fi
IFS= read -r tag
case $tag in homelab-mcp-onboard:*) ;; *) echo BAD_TAG; exit 3;; esac
exec runuser -u "$u" -- sh -c 'set -eu; umask 077; f=$1/.ssh/authorized_keys
if [ -L "$1/.ssh" ] || [ -L "$f" ] || [ ! -f "$f" ]; then echo ABSENT; exit 0; fi
t=$(mktemp "$f.mcp.XXXXXX")
grep -vF -- "$2" "$f" > "$t" || true
chmod 600 "$t"; mv -f "$t" "$f"
echo REMOVED' sh "$h" "$tag"
"""
# Read-only account probe at onboarding prepare (onboarding.py): the account's groups (shown on the card)
# and how many authorized_keys lines already carry the server's key blob, in total and with the
# onboarding tag. Root only resolves the user; the file is read as that user (runuser), never written.
ONBOARD_PROBE=r"""set -eu
u=$1
e=$(getent passwd "$u") || { echo NO_USER; exit 0; }
uid=$(printf %s "$e" | cut -d: -f3); h=$(printf %s "$e" | cut -d: -f6)
if [ -z "$uid" ] || [ "$uid" = 0 ] || [ -z "$h" ] || [ ! -d "$h" ]; then echo NO_USER; exit 0; fi
g=$(id -nG "$u" 2>/dev/null) || g=?
printf 'GROUPS %s\n' "$g"
exec runuser -u "$u" -- sh -c 'f=$1/.ssh/authorized_keys
if [ -L "$1/.ssh" ] || [ -L "$f" ] || [ ! -f "$f" ]; then echo KEYS 0 0; exit 0; fi
a=$(grep -cF -- "$2" "$f" || true); t=$(grep -F -- "$2" "$f" | grep -cF homelab-mcp-onboard: || true)
echo KEYS "$a" "$t"' sh "$h" "$2"
"""
QGA_ONBOARD=tuple(re.compile("sh\x00-c\x00"+re.escape(x)+"\x00sh\x00"+ONBOARD_USER+r"\Z") for x in (ONBOARD_INSTALL,ONBOARD_REVOKE))
QGA_EXEC=QGA_EXEC+(re.compile("sh\x00-c\x00"+re.escape(ONBOARD_PROBE)+"\x00sh\x00"+ONBOARD_USER+r"\x00[A-Za-z0-9+/]{68}\Z"),)
_INPUT=re.compile(r"(?:restrict ssh-ed25519 [A-Za-z0-9+/=]{16,128} homelab-mcp-onboard:[A-Za-z0-9_-]{16,64}|homelab-mcp-onboard:[A-Za-z0-9_-]{16,64})\n\Z")
_NODE=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")

class _Argv(list):
    """An argv built by pvesh_args or qga_exec_args; _pvesh runs nothing else."""

class _ActionArgv(_Argv):
    """A guest exec argv built by qga_exec_args(action=True) for an approved card."""

def _allowed_pvesh(args):
    if not isinstance(args,_Argv): return False
    if args[1:2]==["create"] and args[2].endswith("/agent/exec"):
        # Re-derive the exec form from its parts so a mutated argv cannot pass.
        m=re.fullmatch(r"/nodes/([^/]+)/qemu/([0-9]{3,9})/agent/exec",args[2])
        data=args[-3] if len(args)>=8 and args[-4]=="--input-data" else None
        cmd=args[3:-4] if data is not None else args[3:-2]
        if not m or len(cmd)%2 or any(cmd[i]!="--command" for i in range(0,len(cmd),2)): return False
        try: return list(args)==qga_exec_args(m.group(1),int(m.group(2)),cmd[1::2],action=isinstance(args,_ActionArgv),input_data=data)
        except ValueError: return False
    return len(args)>=5 and args[0]=="pvesh" and args[1] in ("get","create") and args[-2:]==["--output-format","json"]

def qga_exec_args(node,vmid,argv,action=False,input_data=None):
    """pvesh call that starts one allowlisted guest-agent command; anything else is refused.
    action=True (only qga_action) allows exactly the QGA_ACTION/QGA_ONBOARD shapes instead of the
    read-only ones; only the onboarding scripts take input_data (a public key line or a tag)."""
    if not isinstance(node,str) or not _NODE.match(node) or type(vmid) is not int or not 100<=vmid<=999999999:
        raise ValueError("unsupported_exec_target")
    if not isinstance(argv,list) or not argv or not all(isinstance(a,str) and a and "\x00" not in a for a in argv):
        raise ValueError("unsupported_exec_profile")
    joined="\x00".join(argv)
    if action is not True: ok=input_data is None and any(r.match(joined) for r in QGA_EXEC)
    elif input_data is None: ok=any(r.match(joined) for r in QGA_ACTION)
    else: ok=isinstance(input_data,str) and bool(_INPUT.fullmatch(input_data)) and any(r.match(joined) for r in QGA_ONBOARD)
    if not ok: raise ValueError("unsupported_exec_profile")
    args=["pvesh","create","/nodes/"+node+"/qemu/"+str(vmid)+"/agent/exec"]
    for a in argv: args+=["--command",a]
    if input_data is not None: args+=["--input-data",input_data]
    return (_ActionArgv if action is True else _Argv)(args+["--output-format","json"])
SSH_POST=re.compile(r"/api2/json/nodes/[A-Za-z0-9][A-Za-z0-9_.-]{0,62}/(?:qemu|lxc)/[0-9]{3,9}/status/(?:start|shutdown|reboot|stop)\Z")
QUERY={"type=vm":["--type","vm"],"current=1":["--current","1"],"timeframe=hour&cf=AVERAGE":["--timeframe","hour","--cf","AVERAGE"]}

def pvesh_args(method,path):
    """Map one of the fixed API paths onto a local pvesh call on a node; anything else is refused."""
    from urllib.parse import unquote
    if method=="GET" and any(r.fullmatch(path) for r in SSH_GET): verb="get"
    elif method=="POST" and SSH_POST.fullmatch(path): verb="create"
    else: raise ValueError("unsupported_read_path")
    route,_,query=path[len("/api2/json"):].partition("?")
    pid=re.fullmatch(r"pid=([0-9]{1,9})",query)
    extra=["--pid",pid.group(1)] if pid and route.endswith("/agent/exec-status") else QUERY[query] if query else []
    return _Argv(["pvesh",verb,unquote(route),*extra,"--output-format","json"])

@performance_ops.measured('api','proxmox_ssh')
def ssh_request(c,method,path):
    """Same result shape as the API transport, over root SSH and pvesh on a cluster node."""
    return _pvesh(c,pvesh_args(method,path))

@performance_ops.measured('api','proxmox_ssh')
def qga_exec(c,node,vmid,argv):
    """Start one allowlisted guest-agent command (see QGA_EXEC)."""
    # Never fail over: a dropped connection after the start may leave the command running,
    # and a second node would start it again. Ambiguous outcomes are reported as unknown.
    return _pvesh(c,qga_exec_args(node,vmid,argv),failover=False)

@performance_ops.measured('api','proxmox_ssh')
def qga_action(c,node,vmid,argv,input_data=None):
    """Start one approved guest action (see QGA_ACTION/QGA_ONBOARD). Same no-failover rule as qga_exec."""
    return _pvesh(c,qga_exec_args(node,vmid,argv,action=True,input_data=input_data),failover=False)

# ssh messages that prove the connection was never established (nothing was started)
_NOT_STARTED=("host key","permission denied","connection refused","no route to host","could not resolve","network is unreachable","connection timed out during banner")

def _pvesh(c,args,timeout=30,failover=True):
    """Run one allowlisted pvesh argv on the configured node (failover to the others for reads).
    Refuses any argv that is not a fixed read (pvesh_args) or an allowlisted guest exec.
    failover=False (guest exec): only the configured node; a timeout or a dropped
    connection returns status unknown (the command may have started), never a retry."""
    import core
    if not _allowed_pvesh(args): raise ValueError("unsupported_pvesh_call")
    last={"status":"failed","reason":"ssh_unreachable"}
    nodes=[c["node"]]+([n for n in c.get("nodes",[]) if n!=c["node"]] if failover else [])
    for node in nodes:
        r=core.run(node,args,timeout=timeout)
        code=r.get("exit_code")
        if not failover and code in (124,255):
            out=str(r.get("output") or "").lower()
            if code==124 or not any(m in out for m in _NOT_STARTED):
                return {"status":"unknown","reason":"start_outcome_unknown","node":node}
        if code==255:
            out=str(r.get("output") or "").lower()
            last={"status":"failed","reason":"ssh_host_key_unknown" if "host key" in out else "ssh_key_not_authorized" if "permission denied" in out else "ssh_unreachable","node":node}
            continue
        if r.get("truncated"): return {"status":"partial","reason":"response_size_limit"}
        if code!=0:
            out=str(r.get("output") or "").lower()
            return {"status":"failed","reason":"permission_denied" if "permission" in out else "not_found" if "does not exist" in out or "no such" in out else "pvesh_failed","node":node}
        try:
            return {"status":"ok","data":json.loads(r.get("output") or "null"),"via":node}
        except ValueError:
            return {"status":"unknown","reason":"invalid_response"}
    return {**last,"setup":"Root SSH to the Proxmox nodes needs the MCP public key in /etc/pve/priv/authorized_keys and the node host keys in /opt/homelab-mcp/ssh/known_hosts."}

@performance_ops.measured('api','proxmox_request')
def _request(c, method, path, form=None):
    if c.get("transport")=="ssh":
        # The root-SSH transport is read-only (pvesh GET); form writes stay on the API route.
        if form is not None: return {"status":"unknown","reason":"form_unsupported_over_ssh"}
        return ssh_request(c,method,path)
    conn=None
    try:
        # A configured private CA is exclusive; never fall back to unverified TLS.
        ctx=ssl.create_default_context(cafile=c["ca_file"])
        if not ctx.check_hostname or ctx.verify_mode!=ssl.CERT_REQUIRED:
            return {"status":"failed","reason":"tls_policy_invalid"}
        conn=FixedTLSConnection(c,ctx)
        # Finish TLS validation before constructing/sending the auth header.
        conn.connect()
        headers={"Authorization":"PVEAPIToken="+c["token_id"]+"="+c["secret"],
                 "Accept":"application/json","Accept-Encoding":"identity","Connection":"close"}
        body=None
        if form is not None:
            # Only fixed callers pass already validated scalar form fields.
            if method!="POST" and method!="PUT" or not isinstance(form,dict):
                return {"status":"unknown","reason":"invalid_request"}
            body=urlencode(form).encode("ascii")
            headers["Content-Type"]="application/x-www-form-urlencoded"
        conn.request(method,path,body=body,headers=headers)
        response=conn.getresponse()
        code=response.status
        if code!=200:
            reason=("authentication_failed" if code==401 else "permission_denied" if code==403
                    else "redirect_refused" if 300<=code<400 else "unexpected_http_status")
            return {"status":"failed","reason":reason,"http_status":code}
        if response.getheader("Content-Encoding","identity").lower()!="identity":
            return {"status":"partial","reason":"unsupported_content_encoding"}
        raw=response.read(MAX_BODY+1)
        if len(raw)>MAX_BODY: return {"status":"partial","reason":"response_size_limit"}
        data=json.loads(raw)
        if not isinstance(data,dict) or "data" not in data:
            return {"status":"unknown","reason":"invalid_response"}
        return {"status":"ok","data":data["data"]}
    except ssl.SSLCertVerificationError:
        return {"status":"failed","reason":"tls_verification_failed"}
    except ssl.SSLError:
        return {"status":"failed","reason":"tls_unavailable"}
    except (TimeoutError,socket.timeout):
        return {"status":"failed","reason":"connection_timeout"}
    except (OSError,http.client.HTTPException):
        return {"status":"failed","reason":"transport_or_ca_unavailable"}
    except (ValueError,TypeError,UnicodeError):
        return {"status":"unknown","reason":"invalid_response"}
    except Exception:
        return {"status":"unknown","reason":"collection_error"}
    finally:
        if conn is not None:
            try: conn.close()
            except Exception: pass

def get(c,path):
    if path not in PATHS: raise ValueError("unsupported_read_path")
    result = _request(c, "GET", path)
    if result["status"] != "ok": return result
    rows = result["data"]
    if not isinstance(rows,list): return {"status":"unknown","reason":"invalid_response"}
    if len(rows)>MAX_ROWS: return {"status":"partial","reason":"row_limit"}
    return {"status":"ok","rows":rows}

def project_cluster(rows,c):
    clusters=[x for x in rows if isinstance(x,dict) and x.get("type")=="cluster"]
    # Over SSH the strict host key is the identity; an expected name is optional.
    if len(clusters)!=1 or (c["name"] is not None and clusters[0].get("name")!=c["name"]) or not safe_name(clusters[0].get("name")):
        return None
    nodes={}
    for row in rows:
        if not isinstance(row,dict): return None
        if row.get("type")!="node": continue
        name=safe_name(row.get("name"))
        if not name or name in nodes: return None
        online=row.get("online")
        nodes[name]={"name":name,"online":bool(online) if type(online) is int and online in (0,1) else None}
    if c["node"] not in nodes: return None
    q=clusters[0].get("quorate")
    return {"name":clusters[0]["name"],"quorate":bool(q) if type(q) is int and q in (0,1) else None,
            "nodes":sorted(nodes.values(),key=lambda x:x["name"])}

def project_guests(rows,slot,cluster):
    """Do not join clusters on vmid/name; no live SSH identity asserted."""
    nodes={x["name"] for x in cluster["nodes"]}
    seen=set();guests=[];invalid=0
    historic_nodes={n for n,a,c in NODES if c=="historical-cluster-"+slot}
    for row in rows:
        if not isinstance(row,dict):
            invalid+=1;continue
        kind=row.get("type")
        if kind not in ("qemu","lxc"):
            invalid+=1;continue
        vmid=row.get("vmid");name=safe_name(row.get("name"));node=safe_name(row.get("node"))
        if type(vmid) is not int or not 100<=vmid<=999999999 or not name or node not in nodes:
            invalid+=1;continue
        if vmid in seen:
            # Duplicate IDs are inconsistent even if a guest is migrating.
            return {"status":"partial","reason":"duplicate_guest_identity","guests":[]}
        seen.add(vmid)
        template=row.get("template")
        is_template=type(template) is int and template==1
        matches=[host for host,old_node,old_type,old_id in GUESTS if
                 old_node in historic_nodes and old_type==kind and old_id==vmid and host==name]
        guests.append({"id":"pve:"+slot+":"+str(vmid),"vmid":vmid,"type":kind,"name":name,"node":node,
                       "state":row.get("status") if row.get("status") in ("running","stopped","paused","unknown") else "unknown",
                       "template":is_template,"host_candidate":matches[0] if len(matches)==1 and not is_template else None,
                       "host_identity":"historical_id_type_name_match_only" if len(matches)==1 and not is_template else "unresolved"})
    return {"status":"partial" if invalid else "ok","reason":"invalid_guest_rows" if invalid else None,
            "guests":sorted(guests,key=lambda x:x["vmid"])}

MAC=re.compile(r"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})(?![0-9A-Fa-f:])")
MAX_CONFIG_READS=16

def guest_macs(c,guest):
    """MAC addresses of a guest's network devices from its config (fixed GET, VM.Audit)."""
    kind="lxc" if guest["type"]=="lxc" else "qemu"
    r=_request(c,"GET","/api2/json/nodes/"+guest["node"]+"/"+kind+"/"+str(guest["vmid"])+"/config")
    if r["status"]!="ok" or not isinstance(r.get("data"),dict): return None
    macs=set()
    for key,value in r["data"].items():
        if isinstance(key,str) and re.fullmatch(r"net[0-9]{1,2}",key) and isinstance(value,str):
            macs.update(m.lower() for m in MAC.findall(value))
    return sorted(macs)[:8]

def add_guest_macs(c,guests,names):
    """Only for non-template guests that may be a managed host (name or historical candidate); bounded."""
    wanted=[g for g in guests if not g["template"] and (g["name"] in names or g.get("host_candidate") in names)][:MAX_CONFIG_READS]
    if not wanted: return
    with ThreadPoolExecutor(max_workers=4) as pool:
        for g,macs in zip(wanted,pool.map(lambda g:guest_macs(c,g),wanted)):
            if macs is not None: g["macs"]=macs

def inventory_slot(slot,names=frozenset()):
    transport="api" if os.getenv("PVE_CLUSTER_"+slot+"_TRANSPORT","ssh")=="api" else "ssh"
    base={"cluster_slot":slot,"observed_at":int(time.time()),"coverage":"token_visible_only" if transport=="api" else "root_full_view"}
    try:
        c=config(slot)
    except Exception:
        return {**base,"status":"failed","reason":"invalid_admin_configuration"}
    if c is None: return {**base,"status":"not_configured"}
    # API identity must match the administrator's expected cluster before listing guests.
    first=get(c,PATHS[0])
    if first["status"]!="ok": return {**base,**first}
    cluster=project_cluster(first["rows"],c)
    if cluster is None: return {**base,"status":"failed","reason":"cluster_identity_mismatch"}
    result=get(c,PATHS[1])
    if result["status"]!="ok": return {**base,**result,"cluster":cluster}
    guests=project_guests(result["rows"],slot,cluster)
    if names and guests.get("guests"): add_guest_macs(c,guests["guests"],names)
    return {**base,**guests,"cluster":cluster,"source":"root_ssh_pvesh" if c.get("transport")=="ssh" else "authenticated_pve_api",
            "observed_at":int(time.time()),"placement_evidence":"api_reported_not_ssh_host_identity"}

def collect(names=frozenset()):
    started=int(time.time())
    with ThreadPoolExecutor(max_workers=2) as pool:
        clusters=list(pool.map(lambda slot:inventory_slot(slot,frozenset(names)),SLOTS))
    status=("not_configured" if all(c["status"]=="not_configured" for c in clusters)
            else "ok" if all(c["status"]=="ok" for c in clusters) else "partial")
    return {"status":status,"started_at":started,"completed_at":int(time.time()),
            "clusters":clusters,"note":("Root SSH (pvesh) sees every guest of the cluster" if any(c.get("coverage")=="root_full_view" for c in clusters) else "Token-visible observations only")
            +". No update authority or live SSH guest identity inferred from placement."}

NODE_IO_SAMPLE=5

def _number(v):
    return float(v) if isinstance(v,(int,float)) and not isinstance(v,bool) and v==v and abs(v)<1e18 else None

def _load(x):
    try: return _number(float(x)) if isinstance(x,(str,int,float)) and not isinstance(x,bool) else None
    except ValueError: return None

def guest_disk_rates(first,second,node,seconds):
    """Per-guest disk read/write rate on one node from two cluster/resources samples."""
    before={r.get("vmid"):r for r in first if isinstance(r,dict) and r.get("node")==node}
    rates=[]
    for r in second:
        if not isinstance(r,dict) or r.get("node")!=node or r.get("type") not in ("qemu","lxc"): continue
        old=before.get(r.get("vmid"))
        if not old or type(r.get("vmid")) is not int: continue
        values=[_number(x.get(k)) for x in (old,r) for k in ("diskread","diskwrite")]
        if None in values: continue
        read=max(0.0,(values[2]-values[0])/seconds);write=max(0.0,(values[3]-values[1])/seconds)
        rates.append({"vmid":r["vmid"],"type":r["type"],"name":safe_name(r.get("name")),
                      "read_kib_s":round(read/1024),"write_kib_s":round(write/1024)})
    rates.sort(key=lambda g:-(g["read_kib_s"]+g["write_kib_s"]))
    return rates

def node_cpu_sample(node):
    """CPU and IO wait percentages from two /proc/stat samples 2 s apart on the node."""
    import core
    r=core.run(node,["sh","-c","head -n1 /proc/stat; sleep 2; head -n1 /proc/stat"],timeout=15)
    lines=[l.split() for l in str(r.get("output") or "").splitlines() if l.startswith("cpu ")]
    if r.get("exit_code")!=0 or len(lines)!=2: return None
    try:
        a=[int(x) for x in lines[0][1:9]];b=[int(x) for x in lines[1][1:9]]
    except ValueError:
        return None
    d=[y-x for x,y in zip(a,b)];total=sum(d)
    if total<=0: return None
    idle=d[3]+d[4]
    return {"cpu_pct":round((total-idle)/total*100,1),"io_delay_pct":round(d[4]/total*100,1)}

def node_pressure(node):
    """IO pressure (PSI) of the node itself over root SSH; fixed read-only file."""
    import core
    r=core.run(node,["cat","/proc/pressure/io"],timeout=10)
    if r.get("exit_code")!=0: return {"status":"failed"}
    out={"status":"ok"}
    for line in str(r.get("output") or "").splitlines()[:2]:
        kind,_,rest=line.partition(" ")
        if kind in ("some","full"):
            try: out[kind]={k:float(v) for k,v in (x.split("=") for x in rest.split()) if k in ("avg10","avg60","avg300")}
            except ValueError: return {"status":"unknown"}
    return out

def node_io(slot,node):
    """Fixed read-only IO view of one Proxmox node: IO delay now and over the last hour, and the guests doing the most disk IO."""
    base={"cluster_slot":slot,"node":node,"observed_at":int(time.time()),"mutation_authority":False}
    if slot not in SLOTS: raise ValueError("unknown_cluster_slot")
    if not safe_name(node): raise ValueError("invalid_node_name")
    try:
        c=config(slot)
    except Exception:
        return {**base,"status":"failed","reason":"invalid_admin_configuration"}
    if c is None: return {**base,"status":"not_configured"}
    first=get(c,PATHS[0])
    if first["status"]!="ok": return {**base,**first}
    cluster=project_cluster(first["rows"],c)
    if cluster is None: return {**base,"status":"failed","reason":"cluster_identity_mismatch"}
    if node not in {n["name"] for n in cluster["nodes"]}:
        return {**base,"status":"unknown_node","nodes":[n["name"] for n in cluster["nodes"]]}
    out={**base,"status":"ok","cluster":cluster["name"]}
    status=_request(c,"GET","/api2/json/nodes/"+node+"/status")
    if status["status"]=="ok" and isinstance(status.get("data"),dict):
        d=status["data"]
        wait=_number(d.get("wait"));cpu=_number(d.get("cpu"))
        load=d.get("loadavg") if isinstance(d.get("loadavg"),list) else []
        out["now"]={"io_delay_pct":round(wait*100,1) if wait is not None else None,"cpu_pct":round(cpu*100,1) if cpu is not None else None,
                    "loadavg":[_load(x) for x in load[:3]]}
    else:
        out["now"]={"status":status["status"],"reason":status.get("reason")}
    rrd=_request(c,"GET","/api2/json/nodes/"+node+"/rrddata?timeframe=hour&cf=AVERAGE")
    if rrd["status"]=="ok" and isinstance(rrd.get("data"),list):
        series=[_number(r.get("iowait")) for r in rrd["data"][-60:] if isinstance(r,dict)]
        series=[x for x in series if x is not None]
        out["last_hour"]={"io_delay_avg_pct":round(sum(series)/len(series)*100,1),"io_delay_max_pct":round(max(series)*100,1),"samples":len(series)} if series else {"samples":0}
    else:
        out["last_hour"]={"status":rrd["status"],"reason":rrd.get("reason")}
    r1=get(c,PATHS[1])
    if r1["status"]=="ok":
        t=time.monotonic();time.sleep(NODE_IO_SAMPLE)
        r2=get(c,PATHS[1])
        if r2["status"]=="ok":
            rates=guest_disk_rates(r1["rows"],r2["rows"],node,max(0.001,time.monotonic()-t))
            out["guests"]={"top":rates[:5],"guest_count":len(rates),"sample_seconds":NODE_IO_SAMPLE,
                           "note":"Disk counters of the guests as reported by Proxmox; host-level IO (ZFS scrub, backups, NFS exports) is not included."}
        else: out["guests"]={"status":r2["status"],"reason":r2.get("reason")}
    else: out["guests"]={"status":r1["status"],"reason":r1.get("reason")}
    if c.get("transport")=="ssh":
        out["pressure"]=node_pressure(node)
        measured=node_cpu_sample(node)
        if measured:
            # pvesh node status is the last pvestatd value and can read 0; prefer a real 2 s sample.
            out["now"]={**out.get("now",{}),**measured,"source":"proc_stat_2s"}
    parts=[out.get("now",{}).get("io_delay_pct"),out.get("last_hour",{}).get("io_delay_avg_pct")]
    findings=[]
    if any(isinstance(x,float) and x>=10 for x in parts): findings.append("high_io_delay")
    full=((out.get("pressure") or {}).get("full") or {})
    if max(full.get("avg10") or 0,full.get("avg60") or 0)>=10: findings.append("node_io_pressure")
    top=(out.get("guests") or {}).get("top") or []
    if findings and top and top[0]["read_kib_s"]+top[0]["write_kib_s"]>=10240: findings.append("busy_guest")
    if findings and not ("busy_guest" in findings): findings.append("io_delay_without_busy_guest")
    if any(v.get("status") not in (None,"ok") for v in (out["now"],out["last_hour"],out.get("guests",{})) if isinstance(v,dict)):
        out["status"]="partial"
        out["permission_note"]=("Root SSH/pvesh did not answer every read; see the reasons per section." if c.get("transport")=="ssh" else
                                "Node status and RRD need Sys.Audit on /nodes/<node> for the inventory token; the owner decides whether to grant it.")
    out["findings"]=findings
    return out
