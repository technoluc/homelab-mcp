"""Fixed refresh/read Cup v3.6.0 adapter. No user-controlled host, URL, command or headers."""
import json
import re
import core

# Host, container and Compose network of Cup (owner configuration cup.*).
CONTROL = core.CONFIG['cup']['control_host']
CONTAINER = core.CONFIG['cup'].get('container')
NETWORK = core.CONFIG['cup'].get('network')
# The remote interpreter receives only this fixed source plus validated owner
# configuration (container and network name); no caller input.
PROBE = r'''
import ipaddress, json, re, subprocess, urllib.request, sys
from datetime import datetime, timezone
NAME, PROJECT = sys.argv[2], sys.argv[3]
if not all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', v) for v in (NAME, PROJECT)):
    raise ValueError('Invalid Cup container or network name')
def inspect(fmt):
    return subprocess.check_output(
        ['docker','inspect','--type','container','--format',fmt,NAME],
        text=True, timeout=8, stderr=subprocess.DEVNULL).strip()
if inspect('{{.Config.Image}}') != 'ghcr.io/sergi0g/cup:v3.6.0':
    raise ValueError('Unsupported Cup image; review adapter before using another version')
if inspect('{{.State.Running}}') != 'true':
    raise ValueError('Cup not running')
nets = json.loads(inspect('{{json .NetworkSettings.Networks}}'))
ip = ipaddress.IPv4Address(nets[PROJECT]['IPAddress'])
if not any(ip in ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
    raise ValueError('Unexpected Cup network')
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
base='http://'+str(ip)+':8000/api/v3'
started=datetime.now(timezone.utc).replace(microsecond=0)
with opener.open(base+'/refresh',timeout=90) as res:
    if res.status != 200 or res.read(16)!=b'OK':
        raise ValueError('Cup refresh not confirmed')
with opener.open(base+'/json',timeout=12) as res:
    # Optional owner budget for raw API response bytes; never truncate into a scan.
    maximum=int(sys.argv[1])
    if maximum:
        raw=res.read(maximum+1)
        if len(raw)>maximum: raise ValueError('Cup response exceeds configured budget')
        data=json.loads(raw)
    else:
        data=json.load(res)
stamp=datetime.fromisoformat(data['last_updated'].replace('Z','+00:00'))
if stamp.tzinfo is None or stamp<started:
    raise ValueError('Stale Cup scan')
rows = data['images']
if not isinstance(rows,list):
    raise ValueError('Unexpected Cup schema')
def field(value):
    if value is None:
        return None
    # Do not relay arbitrary metadata, URLs, error text or credentials.
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/@+ -]{0,254}',value):
        raise ValueError('Unexpected Cup field')
    return value
def digest(value):
    if not isinstance(value,str) or not re.fullmatch(r'sha256:[a-f0-9]{64}',value):
        raise ValueError('Unexpected Cup digest')
    return value
updates=[]
monitored_images=[]
errors=0
unknown=0
for row in rows:
    image=field(row.get('reference'))
    if not image or '://' in image or ' ' in image:
        raise ValueError('Unexpected image reference')
    server=row.get('server')
    if server is not None and not isinstance(server,str):
        raise ValueError('Unexpected Cup server schema')
    if type(row.get('in_use')) is not bool:
        raise ValueError('Unexpected Cup in_use schema')
    entry={'image':image,'cup_server':field(server or None),'in_use':row['in_use'],'status':'unknown'}
    monitored_images.append(entry)
    result=row.get('result')
    if not isinstance(result,dict):
        unknown+=1
        continue
    if result.get('error') is not None:
        entry['status']='error'
        errors+=1
        continue
    if result.get('has_update') is not True:
        if result.get('has_update') is False: entry['status']='up_to_date'
        if result.get('has_update') is not False:
            unknown+=1
        continue
    entry['status']='update_available'
    info=result.get('info')
    if not isinstance(info,dict) or type(row.get('in_use')) is not bool:
        raise ValueError('Unexpected Cup update schema')
    image=field(row.get('reference'))
    if not image or '://' in image or ' ' in image:
        raise ValueError('Unexpected image reference')
    server=row.get('server')
    if server is not None and not isinstance(server,str):
        raise ValueError('Unexpected Cup server schema')
    kind=info.get('type')
    if kind not in ('digest','version'):
        raise ValueError('Unknown Cup update type')
    update={'image':image,'cup_server':field(server or None),'in_use':row['in_use'],'type':kind}
    if kind=='version':
        update.update({k:field(info.get(k)) for k in ('current_version','new_version','new_tag','version_update_type')})
    else:
        # Digests are optional on older responses; never infer host identity from them.
        local=info.get('local_digests')
        remote=info.get('remote_digest')
        if local is not None:
            if not isinstance(local,list): raise ValueError('Unexpected local digests')
            update['local_digests']=[digest(d) for d in local]
        if remote is not None:
            update['remote_digest']=digest(remote)
    updates.append(update)
out={'source':'Cup v3.6.0','last_updated':field(data['last_updated']),
     'monitored':len(rows),'updates_available':len(updates),
     'in_use_updates':sum(u['in_use'] for u in updates),'errors':errors,
     'unknown':unknown,'refresh_confirmed':True}
# One observed scan, not repeated API requests per page. Explicit sequence and
# end frame distinguish an empty scan from a lost/truncated stream.
def emit(kind,index,value):
    print('CUP_ROW:'+json.dumps([kind,index,value],ensure_ascii=True,separators=(',',':')))
emit('meta',0,out)
for i,row in enumerate(monitored_images): emit('image',i,row)
for i,row in enumerate(updates): emit('update',i,row)
emit('end',0,[len(monitored_images),len(updates)])
'''
# Both probes are fixed code. The cached variant physically omits /refresh.
# It reads CUP's own last scan, never the gateway snapshot or registry directly.
_CACHED_REFRESH_BLOCK = """with opener.open(base+'/refresh',timeout=90) as res:
    if res.status != 200 or res.read(16)!=b'OK':
        raise ValueError('Cup refresh not confirmed')
"""
CACHED_PROBE = PROBE.replace(_CACHED_REFRESH_BLOCK, "").replace(
    "if stamp.tzinfo is None or stamp<started:", "if stamp.tzinfo is None or stamp>datetime.now(timezone.utc):"
).replace("'refresh_confirmed':True", "'refresh_confirmed':False")
if CACHED_PROBE == PROBE or "base+'/refresh'" in CACHED_PROBE:
    raise RuntimeError("Cached CUP probe must not contain a refresh call")

def list_updates():
    return _read(PROBE, True, 120)

def read_cached_updates():
    return _read(CACHED_PROBE, False, 40)

def _frame(line):
    if not line.startswith('CUP_ROW:'):
        raise ValueError('Unexpected Cup projection line')
    value=json.loads(line[8:])
    if not isinstance(value,list) or len(value)!=3 or type(value[1]) is not int:
        raise ValueError('Invalid Cup frame')
    return value


def assemble(records, refresh_confirmed):
    if not isinstance(records,list) or len(records)<2:
        raise RuntimeError('Missing Cup scan frames')
    kind,index,data=records[0]
    if kind!='meta' or index!=0 or not isinstance(data,dict):
        raise RuntimeError('Invalid Cup metadata')
    count,updates=data.get('monitored'),data.get('updates_available')
    if (type(count) is not int or type(updates) is not int or not 0<=updates<=count
            or len(records)!=count+updates+2 or records[-1]!=['end',0,[count,updates]]
            or data.get('refresh_confirmed') is not refresh_confirmed):
        raise RuntimeError('Cup scan completeness or provenance not confirmed')
    def field(value):
        return isinstance(value,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/@+ -]{0,254}',value) is not None
    if data.get("source")!="Cup v3.6.0" or not field(data.get("last_updated")):
        raise RuntimeError("Invalid Cup scan identity")
    images=[]; available=[]
    for pos,(kind,index,row) in enumerate(records[1:-1]):
        target=images if pos<count else available
        if (kind!=('image' if pos<count else 'update') or index!=len(target)
                or not isinstance(row,dict) or not field(row.get('image'))
                or '://' in row['image'] or ' ' in row['image']
                or type(row.get('in_use')) is not bool or 'cup_server' not in row
                or row['cup_server'] is not None and not field(row['cup_server'])):
            raise RuntimeError('Invalid Cup record sequence')
        if kind=='image' and row.get('status') not in ('unknown','error','up_to_date','update_available'):
            raise RuntimeError('Invalid Cup image status')
        if kind=='update' and row.get('type') not in ('digest','version'):
            raise RuntimeError('Invalid Cup update type')
        target.append(row)
    from collections import Counter
    def identity(row): return row['cup_server'],row['image'],row['in_use']
    if (Counter(identity(r) for r in images if r['status']=='update_available')!=Counter(identity(r) for r in available)
            or data.get('in_use_updates')!=sum(r['in_use'] for r in available)
            or data.get('errors')!=sum(r['status']=='error' for r in images)
            or data.get('unknown')!=sum(r['status']=='unknown' for r in images)):
        raise RuntimeError('Cup counts inconsistent with observed records')
    return {**data,'monitored_images':images,'updates':available}


def _read(probe, refresh_confirmed, timeout):
    if not (CONTROL and CONTAINER and NETWORK):
        raise RuntimeError('Cup is not configured (cup.control_host, cup.container and cup.network)')
    budget=core.output_store.number_env('HOMELAB_CUP_RESPONSE_MAX_BYTES',0)
    result=core.run(CONTROL,['python3','-c',probe,str(budget),CONTAINER,NETWORK],timeout=timeout,
                    projection=core.ProjectedLines(_frame,2*1024*1024))
    if result['exit_code'] or result.get('projection_complete') is not True:
        raise RuntimeError('Cup refresh/read failed (no cached fallback); check the configured service, version, network and response schema')
    data=assemble(result.get('projection_records'),refresh_confirmed)
    unresolved=set()
    for row in data['updates']+data['monitored_images']:
        host=row['cup_server'] or CONTROL
        row['host']=host if host in core.HOSTS else None
        if row['host'] is None: unresolved.add(host)
    data['host_mapping_complete']=not unresolved
    data['unmapped_servers']=sorted(unresolved)
    data['scan_mode']='fresh_scan' if refresh_confirmed else 'cached_read'
    data['note']=('Fresh CUP scan.' if refresh_confirmed else 'Historical CUP scan read without refreshing; last_updated is unchanged, never mutation authority.')+' Local images map to '+str(CONTROL)+'; named agents map to configured hosts. CUP reports image location; verify exact stack before execution.'
    return data

def verify_images(scan,host,tags,*,strict=False):
    checks=[]
    for tag in sorted(set(tags)):
        matches=[r for r in scan['monitored_images'] if r['host']==host and r['image']==tag]
        active=[r for r in matches if r['in_use']]
        if scan.get('refresh_confirmed') is False or strict and (scan.get('refresh_confirmed') is not True or len(active)!=1): status='unknown_or_error'
        elif strict and any(r['host']==host and r['image']==tag and r['in_use'] is True for r in scan['updates']): status='update_available'
        elif not active: status='not_in_use' if matches else 'not_monitored'
        elif any(r['status']=='update_available' for r in active): status='update_available'
        elif all(r['status']=='up_to_date' for r in active): status='up_to_date'
        else: status='unknown_or_error'
        checks.append({'image':tag,'status':status})
    return {'last_updated':scan['last_updated'],'refresh_confirmed':scan.get('refresh_confirmed') is True,'images':checks,
            'all_up_to_date':bool(checks) and all(c['status']=='up_to_date' for c in checks)}
