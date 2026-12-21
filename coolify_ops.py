"""Coolify 4.7 service workflow. Fixed, audited SSH/Tinker operations.
No public arbitrary PHP tool; mutations only inside an approved job."""
import json, re, time, secrets, base64, hashlib
import core
import performance_ops
import cup_ops

# Host that runs the Coolify control plane (owner configuration coolify.control_host).
CONTROL=core.CONFIG['coolify']['control_host']
UUID=re.compile(r'[a-zA-Z0-9-]{8,64}\Z')
MARKER='MCP_JSON:'
INSPECT='{"id":{{json .Id}},"name":{{json .Name}},"image_id":{{json .Image}},"tag":{{json .Config.Image}},"state":{{json .State.Status}},"health":{{with index .State "Health"}}{{json .Status}}{{else}}"none"{{end}}}'
def valid_uuid(value):
    if not isinstance(value,str) or not UUID.fullmatch(value): raise ValueError('Invalid Coolify UUID')
    return value

@performance_ops.measured('api','coolify_projection')
def php_json(code,timeout=30):
    # Keep JSON framing intact even when a log contains redaction keywords.
    wrapped='ob_start(); '+code+r' $mcp_out=ob_get_clean(); echo "MCP_B64:".base64_encode($mcp_out)."\n";'
    r=core.run(CONTROL,['docker','exec','coolify','php','artisan','tinker','--execute='+wrapped],timeout=timeout)
    if r['exit_code'] or r.get('truncated'): raise RuntimeError('Coolify command failed or output truncated; inspect Coolify')
    frames=[x[len('MCP_B64:'):] for x in r['output'].splitlines() if x.startswith('MCP_B64:')]
    if len(frames)!=1: raise RuntimeError('Coolify response missing or ambiguous')
    raw=base64.b64decode(frames[0],validate=True).decode('utf-8')
    lines=[x[len(MARKER):] for x in raw.splitlines() if x.startswith(MARKER)]
    if len(lines)!=1: raise RuntimeError('Coolify response missing or ambiguous')
    return json.loads(lines[0])

# Fixed read-only row projections. The hash is over exact emitted JSON, so
# sanitization, missing rows, incidental output and partial reads fail closed.
ROW_MARKER='MCP_ROW:'
ROW_PROJECTION=r'''$mcp_hash=hash_init("sha256"); $mcp_count=0;
foreach($mcp_rows as $mcp_item){$mcp_line=json_encode(["row",$mcp_count,$mcp_project($mcp_item)],JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE); hash_update($mcp_hash,$mcp_line."\n"); echo "MCP_ROW:".$mcp_line."\n"; $mcp_count++;}
echo "MCP_ROW:".json_encode(["end",$mcp_count,hash_final($mcp_hash)],JSON_THROW_ON_ERROR)."\n";'''


def _row_frame(line):
    if not line.startswith(ROW_MARKER): raise ValueError("Unexpected Coolify projection output")
    raw=line[len(ROW_MARKER):]
    row=json.loads(raw)
    if not isinstance(row,list) or len(row)!=3 or type(row[1]) is not int:
        raise ValueError("Invalid Coolify projection record")
    return raw,row


def _assemble_rows(records):
    if not isinstance(records,list) or not records: raise RuntimeError("Coolify projection missing")
    _,end=records[-1]
    count=len(records)-1
    if end[0]!="end" or end[1]!=count or not isinstance(end[2],str):
        raise RuntimeError("Coolify projection incomplete")
    digest=hashlib.sha256(); rows=[]
    for index,(raw,record) in enumerate(records[:-1]):
        if record[0]!="row" or record[1]!=index or not isinstance(record[2],dict):
            raise RuntimeError("Coolify projection sequence invalid")
        digest.update((raw+"\n").encode("utf-8")); rows.append(record[2])
    if digest.hexdigest()!=end[2]: raise RuntimeError("Coolify projection digest mismatch")
    return rows


@performance_ops.measured('api','coolify_record_projection')
def php_records(query, project, timeout=60, prefix=""):
    # Only module-owned query/project constants are passed; never model PHP.
    code=prefix+' $mcp_rows='+query+'; $mcp_project='+project+'; '+ROW_PROJECTION
    r=core.run(CONTROL,['docker','exec','coolify','php','artisan','tinker','--execute='+code],timeout=timeout,
               projection=core.ProjectedLines(_row_frame,2*1024*1024))
    if r.get('exit_code')!=0 or r.get('projection_complete') is not True:
        raise RuntimeError("Coolify projection transport incomplete")
    return _assemble_rows(r.get('projection_records'))


def list_services():
    rows=php_records(r'\App\Models\Service::with("server")->lazyById(100)',r'fn($s)=>["uuid"=>$s->uuid,"name"=>$s->name,"server"=>$s->server?->name,"server_uuid"=>$s->server?->uuid,"status"=>$s->status]')
    return sorted(rows,key=lambda row:(row["name"],row["uuid"]))

def service(uuid):
    valid_uuid(uuid)
    r=php_json(r'$s=\App\Models\Service::where("uuid",'+json.dumps(uuid)+r')->first(); echo "MCP_JSON:".($s===null?"null":json_encode(["uuid"=>$s->uuid,"name"=>$s->name,"server"=>$s->server?->name,"server_uuid"=>$s->server?->uuid,"compose_hash"=>hash("sha256",(string)$s->docker_compose_raw),"applications"=>$s->applications()->orderBy("name")->pluck("name")->values(),"databases"=>$s->databases()->orderBy("name")->pluck("name")->values()],JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE))."\n";')
    if r is None:
        raise ValueError('Unknown Coolify service; resolve the UUID and host with coolify_list_services')
    return r

# Only the service metadata and literal saved image references leave Coolify.
# No raw Compose YAML, interpolation values, environment or exception text.
BATCH_SERVICE_INFO = r'''
function mcp_batch_info($s) {
    $raw=(string)$s->docker_compose_raw;
    $base=["uuid"=>$s->uuid,"name"=>$s->name,"server"=>$s->server?->name,
           "server_uuid"=>$s->server?->uuid,"compose_hash"=>hash("sha256",$raw),
           "applications"=>$s->applications()->orderBy("name")->pluck("name")->values(),
           "databases"=>$s->databases()->orderBy("name")->pluck("name")->values()];
    $images=null;
    try {
        $doc=\Symfony\Component\Yaml\Yaml::parse($raw);
        if(is_array($doc) && !array_key_exists("include",$doc) && is_array($doc["services"]??null)){
            $images=[];
            foreach($doc["services"] as $name=>$part){
                if(!is_string($name) || !is_array($part) ||
                    array_key_exists("build",$part) || array_key_exists("extends",$part) ||
                    array_key_exists("profiles",$part) || ($part["scale"]??1)!==1 ||
                    ($part["deploy"]["replicas"]??1)!==1){
                    $images=null; break;
                }
                $img=$part["image"]??null;
                if(!is_string($img) || !preg_match("~^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,511}$~D",$img) || str_contains($img,"://")){
                    $images=null; break;
                }
                $images[$name]=$img;
            }
        }
    } catch(\Throwable $e) { $images=null; }
    return ["service"=>$base,"saved_images"=>$images];
}
'''

def batch_service(uuid):
    valid_uuid(uuid)
    return php_json(BATCH_SERVICE_INFO+r'$s=\App\Models\Service::where("uuid",'+json.dumps(uuid)+r')->firstOrFail(); echo "MCP_JSON:".json_encode(mcp_batch_info($s),JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE)."\n";')

def list_batch_services():
    rows=php_records(r'\App\Models\Service::with("server")->lazyById(100)',
                     r'fn($s)=>mcp_batch_info($s)',prefix=BATCH_SERVICE_INFO)
    return sorted(rows,key=lambda row:(row["service"]["name"],row["service"]["uuid"]))

def snapshot(host,uuid):
    valid_uuid(uuid)
    r=core.run(host,['docker','ps','-aq','--no-trunc','--filter','label=com.docker.compose.project='+uuid],
               projection=core.ProjectedLines(core.container_id,65))
    if r.get('exit_code')!=0 or r.get('projection_complete') is not True: raise RuntimeError('Unable to list stack containers')
    ids=r['projection_records']
    if len(set(ids))!=len(ids): raise RuntimeError('Duplicate stack container ID')
    rows=[]
    fields={'id','name','image_id','tag','state','health'}
    for pos in range(0,len(ids),16):
        batch=ids[pos:pos+16]
        r=core.run(host,['docker','inspect','--format',INSPECT]+[core.container_id(i) for i in batch],
                   projection=core.ProjectedLines(json.loads,2*1024*1024))
        if r.get('exit_code')!=0 or r.get('projection_complete') is not True: raise RuntimeError('Unable to inspect stack containers')
        observed=r['projection_records']
        if (len(observed)!=len(batch) or any(not isinstance(row,dict) or set(row)!=fields
                or any(not isinstance(v,str) or not v for v in row.values())
                or not re.fullmatch(r'sha256:[a-f0-9]{64}',row['image_id']) for row in observed)
                or {row['id'] for row in observed}!=set(batch)):
            raise RuntimeError('Incomplete or invalid container snapshot')
        rows.extend(observed)
    return sorted(rows,key=lambda x:x['name'])

def prepare_update(host,uuid,timeout=1200,workflow_id=None,step_key=None):
    if not isinstance(host,str) or not core.managed_host(host): raise ValueError('Unknown target host')
    if not 120<=timeout<=3600: raise ValueError('Timeout must be 120-3600 seconds')
    import workflow_ops
    valid_uuid(uuid)
    parameters={'timeout':timeout}
    workflow_ops.adapter_preflight(workflow_id,step_key,host,'coolify:update',uuid,parameters)
    s=service(uuid)
    import batch_ops
    # Host parity: a mapped host (configured, or onboarded with a freshly proven mapping) must be the service's server.
    if host in batch_ops.COOLIFY_SERVERS and s.get('server_uuid')!=batch_ops.COOLIFY_SERVERS.confirm(host):
        raise ValueError('Coolify server does not match target host')
    before=snapshot(host,uuid)
    if not before or not any(c['state']=='running' for c in before):
        raise ValueError('No running stack found on this host; verify resource and target')
    # Require a named Coolify component on the target, in addition to the exact compose project label.
    expected={f'/{part}-{uuid}' for part in s['applications']+s['databases']}
    if not expected.intersection(c['name'] for c in before):
        raise ValueError('Coolify components do not match target stack')
    token=secrets.token_urlsafe(24)
    payload={'host':host,'uuid':uuid,'service':s,'before':before,'timeout':timeout}
    with core.transaction() as db:
        if workflow_id is not None:
            db.execute('BEGIN IMMEDIATE')
            workflow_ops.bind_adapter(db,workflow_id,step_key,host,'coolify:update',uuid,parameters,token)
        db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(token,host,json.dumps(payload),'coolify_update',int(time.time())+600,'pending',''))
    return {'id':token,'host':host,'action':'coolify_update','title':'Update '+s['name'],'service_uuid':uuid,'service':s,'before':before,'timeout':timeout,'script':'Coolify: Pull Latest Images & Restart (entire saved Compose stack). Follow exact Activity ID; verify containers, health and local image IDs.','impact':'Entire stack may restart, including databases. Coolify applies the saved configuration and may remove orphans; no rollback is automatic.'}

def start(uuid,server_uuid,compose_hash):
    valid_uuid(uuid)
    # Server UUID is taken from the read-only service record, not from model-supplied PHP.
    valid_uuid(server_uuid)
    if not re.fullmatch(r'[a-f0-9]{64}',compose_hash): raise ValueError('Invalid configuration fingerprint')
    return php_json(r'$s=\App\Models\Service::where("uuid",'+json.dumps(uuid)+r')->firstOrFail(); if($s->server?->uuid!=='+json.dumps(server_uuid)+r' || hash("sha256",(string)$s->docker_compose_raw)!=='+json.dumps(compose_hash)+r'){throw new \RuntimeException("Target or saved Compose changed");} $a=\App\Actions\Service\StartService::run(service:$s,pullLatestImages:true); if(!$a || !$a->id){throw new \RuntimeException("Missing activity");} echo "MCP_JSON:".json_encode(["activity_id"=>$a->id])."\n";',timeout=120)

def activity(uuid,activity_id):
    valid_uuid(uuid)
    if type(activity_id)!=int or activity_id<1: raise ValueError('Invalid activity id')
    return php_json(r'$a=\Spatie\Activitylog\Models\Activity::query()->whereKey('+str(activity_id)+r')->where("properties->type_uuid",'+json.dumps(uuid)+r')->firstOrFail(); $p=$a->properties; $log=\App\Actions\CoolifyTask\RunRemoteProcess::decodeOutput($a); echo "MCP_JSON:".json_encode(["status"=>$p->get("status"),"exit_code"=>$p->get("exitCode"),"logs"=>mb_strcut($log,-8000,null,"UTF-8")],JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE)."\n";')

def verify(host,before,after):
    current={c['name']:c for c in after}
    checks=[]
    for old in before:
        if old['state']!='running': continue
        new=current.get(old['name'])
        c={'name':old['name'],'old_container':old['id'],'old_image':old['image_id']}
        if not new:
            c.update(ok=False,reason='missing'); checks.append(c); continue
        c.update(new_container=new['id'],new_image=new['image_id'],tag=new['tag'],health=new['health'],state=new['state'],image_changed=old['image_id']!=new['image_id'],recreated=old['id']!=new['id'])
        if new['tag'].startswith('-'): raise ValueError('Invalid image tag')
        r=core.run(host,['docker','image','inspect','--format','{{.Id}}','--',new['tag']])
        c['matches_local_tag']=r['exit_code']==0 and r['output'].strip()==new['image_id']
        c['ok']=new['state']=='running' and new['health'] in ('healthy','none') and c['recreated'] and c['matches_local_tag'] and old['tag']==new['tag'] and (old['health']=='none' or new['health']=='healthy')
        checks.append(c)
    unexpected=[c['name'] for c in after if c['health']=='unhealthy' or c['state'] in ('restarting','dead') or (c['state']=='exited' and c['name'] not in {o['name'] for o in before})]
    return bool(checks) and all(c['ok'] for c in checks) and not unexpected,checks,unexpected

def execute_update(token,p,*,progress_callback=None,strict_cup=False,before_start=None):
    host,uuid=p['host'],p['uuid']
    deadline=time.monotonic()+p['timeout']
    details={'title':'Update '+p['service']['name'],'service_uuid':uuid,'target':host,'before':p['before']}
    def progress(stage,logs=None):
        if progress_callback is None: core.job_update(token,stage,details,logs)
        else: progress_callback(stage,details,logs)
    def failure(message,code=1):
        return {'exit_code':code,'output':message,'verification':details,'outcome':'not verified; inspect before retry'}
    progress('preflight')
    if service(uuid)!=p['service'] or snapshot(host,uuid)!=p['before']:
        return failure('Service or container snapshot changed after review; prepare a new request')
    if before_start is not None: before_start()
    progress('starting')
    a=start(uuid,p['service']['server_uuid'],p['service']['compose_hash'])
    aid=a['activity_id']
    if type(aid)!=int or aid<1: return failure('Invalid Coolify activity ID')
    details['activity_id']=aid
    progress('deployment')
    while time.monotonic()<deadline:
        a=activity(uuid,aid)
        details['coolify_status']=a['status']
        details['coolify_exit_code']=a['exit_code']
        progress('deployment',a['logs'])
        if a['status']=='finished' and a['exit_code']==0: break
        if a['status'] in ('error','killed','cancelled','closed') or (a['exit_code'] is not None and a['exit_code']!=0):
            return failure('Coolify deployment failed or was interrupted')
        time.sleep(4)
    else: return failure('Timed out waiting for Coolify activity; it may still be running',124)
    def verify_cup(containers):
        progress('cup_verification')
        try:
            scan=cup_ops.list_updates()
            tags=[c['tag'] for c in containers if c['state']=='running']
            details['cup']=cup_ops.verify_images(scan,host,tags,strict=True) if strict_cup else cup_ops.verify_images(scan,host,tags)
        except Exception:
            details['cup']={'refresh_confirmed':False,'all_up_to_date':False,'error':'Cup post-deployment verification unavailable'}
        progress('cup_verification')
    progress('verifying')
    while time.monotonic()<deadline:
        try:
            after=snapshot(host,uuid)
            ok,checks,unexpected=verify(host,p['before'],after)
        except (RuntimeError,ValueError):
            time.sleep(5)
            continue
        details.update(after=after,checks=checks,unexpected=unexpected)
        progress('verifying')
        if ok:
            details['image_changed']=any(c['image_changed'] for c in checks)
            details['registry_digest_verified']=False
            details['health_without_check']=[c['name'] for c in checks if c['health']=='none']
            verify_cup(after)
            cup=details['cup']
            message='Coolify finished; replacement containers running and configured local image IDs verified. '
            if cup['all_up_to_date']:
                message+='Fresh Cup scan reports all running stack image references up to date on this host.'
            elif cup['refresh_confirmed']:
                message+='Fresh Cup scan does not confirm all stack images up to date; see per-image results.'
            else:
                message+='Cup verification unavailable; image update not confirmed by Cup.'
            progress('verified')
            return {'exit_code':0,'output':message,'verification':details,'outcome':'verified_runtime'}
        time.sleep(5)
    verify_cup(details.get('after',[]))
    return failure('Coolify finished, but runtime/image/health verification did not pass before timeout',124)


# Host parity (v0.16 §5f): a verified onboarded host that Coolify also manages gets its server UUID without
# configuration. The controller compares server IPs with the verified registration addresses itself and
# returns only exact matches with their SSH port. An address alone proves nothing (the same private subnet can
# exist on two networks): the mapping also needs the pinned host key, read from Coolify's own host.
ONBOARDED_SERVER_MATCH = r'''
$mcp_want=json_decode('%s',true);
$mcp_hits=[];
foreach(\App\Models\Server::query()->orderBy("id")->limit(51)->get() as $s){
    if(in_array((string)$s->ip,$mcp_want,true)){$mcp_hits[]=[$s->uuid,(string)$s->ip,(int)$s->port];}
}
echo "MCP_JSON:".json_encode($mcp_hits,JSON_THROW_ON_ERROR)."\n";
'''


def onboarded_servers(addresses):
    """address -> (Coolify server UUID, SSH port) for exact, unique IP matches (addresses: verified registration IPv4s)."""
    import ipaddress
    want = sorted({str(ipaddress.IPv4Address(a)) for a in addresses})[:32]
    if not want:
        return {}
    rows = php_json(ONBOARDED_SERVER_MATCH % json.dumps(want), timeout=60)
    if not isinstance(rows, list) or len(rows) > 51:
        raise RuntimeError("Unexpected Coolify server match")
    hits = {}
    for row in rows:
        if not (isinstance(row, list) and len(row) == 3 and row[1] in want and type(row[2]) is int and 0 < row[2] < 65536):
            raise RuntimeError("Invalid Coolify server match")
        hits.setdefault(row[1], []).append((valid_uuid(row[0]), row[2]))
    return {a: u[0] for a, u in hits.items() if len(u) == 1}


def server_host_keys(address, port):
    """Host keys that address:port presents to the Coolify host (keyscan, no login): proves which machine Coolify reaches.
    shortcut: scanned from the Coolify host, not inside its container; both share the host's routes on a bridge network."""
    import ipaddress
    address = str(ipaddress.IPv4Address(address))
    if type(port) is not int or not 0 < port < 65536:
        raise ValueError("Invalid SSH port")
    r = core.run(CONTROL, ['ssh-keyscan', '-T', '5', '-p', str(port), address], timeout=20)
    if r.get('truncated'):
        raise RuntimeError('Host key scan output truncated')
    keys = set()
    for line in r['output'].splitlines():
        f = line.split()
        if len(f) >= 3 and not line.startswith('#'):
            keys.add(f[1] + ' ' + f[2])
    return keys


# Provisioning target discovery (#84). Fixed read-only projection; no model-
# supplied PHP, credentials, raw Compose, server addresses or environment values.
PROVISION_TARGETS = r'''
$projects=\App\Models\Project::query()->orderBy("id")->limit(51)->get();
$servers=\App\Models\Server::query()->orderBy("id")->limit(51)->get();
if($projects->count()>50 || $servers->count()>50){throw new \RuntimeException("Target inventory limit exceeded");}
$groups=[];
foreach($projects as $p){
    $key=(string)$p->team_id;
    $groups[$key]??=["projects"=>[],"servers"=>[]];
    $envs=$p->environments()->orderBy("id")->limit(26)->get();
    if($envs->count()>25){throw new \RuntimeException("Environment inventory limit exceeded");}
    $groups[$key]["projects"][]=["uuid"=>$p->uuid,"name"=>$p->name,"environments"=>$envs->map(fn($e)=>["uuid"=>$e->uuid,"name"=>$e->name])->values()];
}
foreach($servers as $s){
    $key=(string)$s->team_id;
    $groups[$key]??=["projects"=>[],"servers"=>[]];
    $dest=$s->standaloneDockers()->orderBy("id")->limit(26)->get();
    if($dest->count()>25){throw new \RuntimeException("Destination inventory limit exceeded");}
    $groups[$key]["servers"][]=["uuid"=>$s->uuid,"name"=>$s->name,"can_host_resources"=>$s->canHostResources(),"destinations"=>$dest->map(fn($d)=>["uuid"=>$d->uuid,"name"=>$d->name])->values()];
}
echo "MCP_JSON:".json_encode(array_values($groups),JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)."\n";
'''


def list_provision_targets():
    """Return bounded team-consistent target groups, never raw model objects."""
    raw = php_json(PROVISION_TARGETS, timeout=60)

    def rows(value, maximum):
        if not isinstance(value, list) or len(value) > maximum:
            raise RuntimeError("Unexpected Coolify target inventory; no target selected")
        return value

    def identity(row):
        if not isinstance(row, dict):
            raise RuntimeError("Invalid Coolify target identity")
        uuid = valid_uuid(row.get("uuid"))
        name = row.get("name")
        if not isinstance(name, str) or not name or len(name) > 255 or any(ord(c) < 32 or ord(c) == 127 for c in name):
            raise RuntimeError("Invalid Coolify target name")
        return {"uuid": uuid, "name": name}

    groups = []
    seen = {kind: set() for kind in ("projects", "environments", "servers", "destinations")}

    def unique(row, kind):
        entry = identity(row)
        if entry["uuid"] in seen[kind]:
            raise RuntimeError("Duplicate Coolify target identity")
        seen[kind].add(entry["uuid"])
        return entry

    for group in rows(raw, 100):
        if not isinstance(group, dict):
            raise RuntimeError("Invalid Coolify target group")
        projects, servers = [], []
        for project in rows(group.get("projects"), 50):
            item = unique(project, "projects")
            item["environments"] = [unique(env, "environments") for env in rows(project.get("environments"), 25)]
            projects.append(item)
        for server in rows(group.get("servers"), 50):
            item = unique(server, "servers")
            if type(server.get("can_host_resources")) is not bool:
                raise RuntimeError("Unknown Coolify deployment eligibility")
            item["can_host_resources"] = server["can_host_resources"]
            item["destinations"] = [unique(dest, "destinations") for dest in rows(server.get("destinations"), 25)]
            servers.append(item)
        groups.append({"projects": projects, "servers": servers})
    if len(seen["projects"]) > 50 or len(seen["servers"]) > 50:
        raise RuntimeError("Coolify target inventory limit exceeded")
    return {"groups": groups, "scope": "standalone Docker destinations; group membership indicates same Coolify team",
            "runtime_verified": False}


CONFIG_COMPARE_FIELDS = ("raw_compose", "generated_compose", "environment_metadata", "placement",
                         "component_inventory", "route_configuration", "database_exposure", "service_name")


def configuration_comparison(host, current, routes, *, check_plan, placement_matches):
    """Compare current observation with immutable verified native configuration records.

    This is metadata evidence, not rollback eligibility or mutation authority.
    No Compose text, environment values or fingerprints leave this comparison.
    """
    base={"status":"no_verified_history","baseline_action_id":None,"previous_action_id":None,
          "fields":{},"rollback_verified":False}
    matches=[]
    try:
        with core.transaction() as db:
            rows=db.execute("SELECT id,host,container,result FROM actions WHERE action=? AND state='succeeded' ORDER BY rowid DESC",("coolify_provision",))
            for aid,record_host,raw,result in rows:
                stored=json.loads(result)
                verification=stored.get("verification",{})
                saved=verification.get("saved",{})
                if saved.get("uuid")!=current["uuid"]:
                    continue
                if stored.get("outcome") not in ("created_verified","configured_verified"):
                    continue
                envelope=json.loads(raw);plan=check_plan(envelope);op=plan["operation"]
                target=plan["target"]
                if (not re.fullmatch(r"[A-Za-z0-9_-]{32}",aid) or stored.get("exit_code")!=0
                        or op not in ("create","configure")
                        or stored["outcome"]!={"create":"created_verified","configure":"configured_verified"}[op]
                        or verification.get("operation")!=op or verification.get("service_uuid")!=current["uuid"]
                        or verification.get("fingerprint")!=envelope["fingerprint"] or verification.get("target")!=target
                        or target.get("host")!=record_host or not placement_matches(saved,target)
                        or any(not isinstance(saved.get(k),str) or not re.fullmatch(r"[a-f0-9]{64}",saved[k]) for k in ("compose_hash","generated_hash","env_hash"))
                        or saved["compose_hash"]!=hashlib.sha256(plan["compose"].encode()).hexdigest()
                        or op=="configure" and plan["before"]["uuid"]!=current["uuid"]):
                    raise ValueError("Invalid verified configuration evidence")
                matches.append((aid,record_host,plan,saved))
                if len(matches)==2: break
        if not matches: return base
        aid,record_host,plan,saved=matches[0]
        if plan["operation"]=="configure":
            expected={k:dict(v) for k,v in plan["routes"].items()}
            expected[plan["component"]]["domains"]=plan["new_domains"]
            routes_match=routes==expected
        else:
            # Create verification recorded private/no domains, not application UUIDs.
            routes_match=set(routes)==set(saved["applications"]) and all(not row["domains"] for row in routes.values())
        tests=(current["compose_hash"]==saved["compose_hash"],current["generated_hash"]==saved["generated_hash"],
               current["env_hash"]==saved["env_hash"],host==record_host and placement_matches(current,saved),
               all(current[k]==saved[k] for k in ("applications","databases")),routes_match,
               current["public_databases"]==saved["public_databases"],current["name"]==saved["name"])
        fields={k:"match" if match else "changed" for k,match in zip(CONFIG_COMPARE_FIELDS,tests)}
        # Generated Compose is derived and can legitimately change after deploy.
        changed=any(v=="changed" for k,v in fields.items() if k!="generated_compose")
        return {**base,"status":"changed" if changed else "match","baseline_action_id":aid,
                "previous_action_id":matches[1][0] if len(matches)>1 else None,"fields":fields}
    except (ValueError,TypeError,KeyError,AttributeError):
        return {**base,"status":"unavailable"}
