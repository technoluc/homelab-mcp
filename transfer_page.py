"""Standalone, standard-library Tailscale transfer page (executed only after approval)."""
import hashlib, html, http.server, ipaddress, json, os, pathlib, secrets, shutil, stat, subprocess, sys, tempfile, time, urllib.parse

STYLE = """<style>
:root{color-scheme:light dark;font-family:system-ui,-apple-system,sans-serif}
body{max-width:660px;margin:auto;padding:24px;background:#10141d;color:#f2f4fa}
h1{font-size:26px;margin:12px 0}p,small{color:#b9c3d5;line-height:1.5}
article{background:#1b2331;border:1px solid #344359;border-radius:14px;padding:18px;margin:12px 0;overflow-wrap:anywhere}
a,button,label.pick{color:#10141d;background:#a3ccff;border:0;border-radius:9px;padding:12px 16px;font-weight:700;display:inline-block;text-decoration:none;cursor:pointer;font:inherit;font-weight:600}
button:disabled{opacity:.5;cursor:default}small{display:block;margin:8px 0}
progress{width:100%;height:16px}input{max-width:100%}.tag{font-size:13px;color:#a3ccff}
#status{white-space:pre-wrap;overflow-wrap:anywhere}code{overflow-wrap:anywhere}
</style>"""
UPLOAD = """<article><h2>Bestand uploaden</h2><p>Kies een bestand op je apparaat. Het wordt ongewijzigd opgeslagen onder de goedgekeurde naam.</p>
<input type="file" id="file"><p id="selection">Geen bestand geselecteerd</p>
<button id="send" disabled>Upload starten</button><p><progress id="progress" max="100" value="0"></progress></p><p id="status" role="status" aria-live="polite"></p></article>
<script>
const f=document.getElementById('file'), b=document.getElementById('send'), s=document.getElementById('status'), p=document.getElementById('progress'), sel=document.getElementById('selection');
f.onchange=()=>{let x=f.files[0];b.disabled=!x;sel.textContent=x?x.name+' · '+(x.size/1048576).toFixed(2)+' MiB':'Geen bestand geselecteerd'};
b.onclick=()=>{let x=f.files[0];if(!x)return;b.disabled=true;f.disabled=true;s.textContent='Upload bezig…';p.value=0;let r=new XMLHttpRequest();r.open('POST',location.pathname);r.upload.onprogress=e=>{if(e.lengthComputable)p.value=100*e.loaded/e.total};r.onload=()=>{s.textContent=r.responseText;if(r.status===200){p.value=100}else{b.disabled=false;f.disabled=false}};r.onerror=()=>{s.textContent='Verbinding verbroken. Controleer de status voordat je opnieuw probeert.';f.disabled=false};r.send(x)};
</script>"""

class DownloadCompletion:
    """Track complete server writes by approved entry index, not filename or client receipt."""
    def __init__(self, keys, auto_close):
        self.keys=frozenset(keys)
        self.served=set()
        self.evidence={}
        self.auto_close=auto_close
    def mark_served(self, key, size=None, digest=None):
        if key not in self.keys:
            raise ValueError("Unknown approved download entry")
        self.served.add(key)
        if size is not None and digest is not None:
            self.evidence[key]={"index":int(key),"bytes":size,"sha256":digest}
    @property
    def complete(self):
        return bool(self.keys) and self.served==self.keys
    @property
    def should_close(self):
        return self.auto_close and self.complete

def attachment_disposition(name):
    """Safe ASCII header plus RFC 5987 encoding of the approved filename."""
    # Quotes, control characters and non-ASCII must not enter raw headers.
    fallback=''.join(c if 32<=ord(c)<127 and c not in '"\\' else '_' for c in name)
    return 'attachment; filename="'+fallback+'"; filename*=UTF-8\'\''+urllib.parse.quote(name,safe='',errors='replace')


def valid_close_request(origin, expected_origin, content_type, body, close_token):
    """A session-scoped capability, never an arbitrary process or path."""
    import hmac
    if origin != expected_origin or content_type != 'text/plain' or not isinstance(body, bytes):
        return False
    expected = close_token.encode('ascii')
    return len(body) == len(expected) and hmac.compare_digest(body, expected)


def main():
    cfg=json.loads(sys.argv[1])
    private=cfg.pop('_control',None)
    control=RemoteSession(private['id'],private['nonce']) if private is not None else None
    opened={}
    try:
        serve_page(cfg,control,opened)
    finally:
        for f,_,_ in opened.values(): f.close()
        if control is not None:
            control.close()
            print('TRANSFER_CONTROL_CLOSED:',control.id,flush=True)


def serve_page(cfg,control,opened):
    def stop_requested():
        return control is not None and control.stop.is_set()
    if stop_requested(): raise SystemExit('Session stopped before startup')
    ip=subprocess.check_output(['tailscale','ip','-4'],text=True,timeout=10).strip()
    if ipaddress.ip_address(ip) not in ipaddress.ip_network('100.64.0.0/10'):
        raise SystemExit('No Tailscale IPv4 address')
    token=secrets.token_urlsafe(24)
    route='/'+token+'/'
    close_token=secrets.token_urlsafe(24)
    upload=cfg['mode']=='upload'
    auto_close=cfg.get('close_after_downloads',False)
    if type(auto_close) is not bool or (upload and auto_close):
        raise SystemExit('Invalid download completion policy')
    if upload:
        base=pathlib.Path.home()/'homelab-transfers'
        base.mkdir(mode=0o700,exist_ok=True)
        if base.is_symlink() or not base.is_dir(): raise SystemExit('Unsafe inbox')
        dest=base/cfg['name']
        if dest.exists() or dest.is_symlink(): raise SystemExit('Destination exists; no overwrite')
        body='<article><small>Bestemming</small><code>'+html.escape(str(dest))+'</code><small>Maximum 256 MiB · geen overschrijving</small></article>'+UPLOAD
    else:
        for i,path in enumerate(cfg['paths']):
            fd=os.open(os.path.expanduser(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            f=os.fdopen(fd,'rb')
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                f.close();raise SystemExit('Only regular files allowed')
            opened[str(i)]=(f,pathlib.Path(path).name,st.st_size)
        body=''.join('<article><strong>'+html.escape(n)+'</strong><small>'+f'{size/1048576:.2f} MiB'+'</small><a href="'+route+i+'">Download</a></article>' for i,(f,n,size) in opened.items())
    body += '<article><h2>Sessie sluiten</h2><p>Sluit alleen deze tijdelijke bestandspagina. Reeds opgeslagen bestanden blijven behouden. Een lopende overdracht kan eerst moeten eindigen.</p><button id="close-session">Sluit deze sessie</button><p id="close-status" role="status"></p></article><script>const closeButton=document.getElementById("close-session"),closeStatus=document.getElementById("close-status");closeButton.addEventListener("click",async e=>{if(!e.isTrusted||closeButton.disabled)return;closeButton.disabled=true;closeStatus.textContent="Sluiting aanvragen…";try{const r=await fetch('+json.dumps(route+'close')+', {method:"POST",headers:{"Content-Type":"text/plain"},body:'+json.dumps(close_token)+',referrerPolicy:"same-origin",credentials:"same-origin"});if(!r.ok)throw Error("Unconfirmed");closeStatus.textContent="Sluiting aangevraagd. Controleer de oorspronkelijke jobstatus voor bevestiging."}catch{closeStatus.textContent="Sluiting niet bevestigd. Controleer de oorspronkelijke jobstatus; geen automatische herhaling."}});</script>'
    completion=DownloadCompletion(opened,auto_close)
    title='Bestanden uploaden' if upload else 'Bestanden downloaden'
    page=('<!doctype html><html lang="nl"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer"><title>'+title+'</title>'+STYLE+'<span class="tag">HOMELAB · PRIVÉ VIA TAILSCALE</span><h1>'+title+'</h1><p>Deze tijdelijke sessie sluit automatisch na '+str(cfg['minutes'])+' minuten.'+(' De sessie sluit eerder zodra alle geselecteerde bestanden door de server zijn verstuurd; dit bevestigt niet dat je apparaat ze heeft opgeslagen.' if auto_close else '')+'</p>'+body+'</html>').encode()
    deadline=time.monotonic()+cfg['minutes']*60
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def setup(self):
            super().setup();self.connection.settimeout(20)
            if control is not None: control.attach(self.connection)
        def finish(self):
            try: super().finish()
            finally:
                if control is not None: control.detach(self.connection)
        def reply(self,status,data,mime='text/plain; charset=utf-8',head=False):
            if isinstance(data,str): data=data.encode()
            self.send_response(status)
            self.send_header('Content-Type',mime)
            self.send_header('Content-Length',str(len(data)))
            self.send_header('Cache-Control','no-store')
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('X-Content-Type-Options','nosniff')
            self.end_headers()
            if not head:self.wfile.write(data)
        def serve(self,head=False):
            if stop_requested() or self.server.closed_by_user or time.monotonic()>=deadline: return self.reply(410,'Session expired',head=head)
            path=urllib.parse.urlsplit(self.path).path
            if path in (route,route[:-1]): return self.reply(200,page,'text/html; charset=utf-8',head)
            if upload or not path.startswith(route) or path[len(route):] not in opened:
                return self.reply(404,'Not found',head=head)
            f,n,size=opened[path[len(route):]]
            f.seek(0)
            self.send_response(200)
            self.send_header('Content-Type','application/octet-stream')
            self.send_header('Content-Disposition',attachment_disposition(n))
            self.send_header('Content-Length',str(size))
            self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff')
            self.end_headers()
            if head:return
            remaining=size
            digest=hashlib.sha256()
            try:
                while remaining:
                    if stop_requested() or time.monotonic()>=deadline: raise TimeoutError()
                    chunk=f.read(min(1024*1024,remaining))
                    if not chunk:raise IOError('File changed')
                    self.wfile.write(chunk);digest.update(chunk);remaining-=len(chunk)
                self.wfile.flush()
                completion.mark_served(path[len(route):],size,digest.hexdigest())
                print('DOWNLOAD_SERVED:',json.dumps(n,ensure_ascii=True),flush=True)
                if completion.should_close:self.server.done=True
            except (OSError,TimeoutError):
                print('DOWNLOAD_INTERRUPTED:',json.dumps(n,ensure_ascii=True),flush=True)
        def do_GET(self):self.serve()
        def do_HEAD(self):self.serve(True)
        def do_POST(self):
            if self.path==route+'close':
                if stop_requested() or self.server.done or self.server.closed_by_user or time.monotonic()>=deadline:
                    return self.reply(410,'Session closed or expired')
                expected_origin='http://'+ip+':'+str(self.server.server_port)
                try:
                    length=int(self.headers.get('Content-Length','-1'))
                except ValueError:
                    return self.reply(400,'Invalid request')
                if length!=len(close_token) or self.headers.get('Transfer-Encoding') or self.headers.get('Origin')!=expected_origin:
                    return self.reply(403,'Invalid close request')
                try:
                    body=self.rfile.read(length)
                except OSError:
                    return self.reply(400,'Incomplete request')
                if not valid_close_request(self.headers.get('Origin'),expected_origin,self.headers.get('Content-Type'),body,close_token):
                    return self.reply(403,'Invalid close request')
                # A lost response must not cause another execution or keep the session open.
                self.server.closed_by_user=True
                return self.reply(200,'Close requested; verify job status')
            if stop_requested() or not upload or self.path!=route or self.server.done or time.monotonic()>=deadline:
                return self.reply(404,'Not found')
            # Browser cross-origin posts are refused; URL is a random capability.
            origin=self.headers.get('Origin')
            if origin and origin!='http://'+ip+':'+str(self.server.server_port):
                return self.reply(403,'Invalid origin')
            try: size=int(self.headers.get('Content-Length','-1'))
            except ValueError:return self.reply(400,'Invalid length')
            if not 0<=size<=256*1024*1024:return self.reply(413,'Maximum 256 MiB')
            fd,tmp=tempfile.mkstemp(dir=base)
            try:
                digest=hashlib.sha256();remaining=size
                with os.fdopen(fd,'wb') as f:
                    while remaining:
                        if stop_requested() or time.monotonic()>=deadline:raise TimeoutError()
                        chunk=self.rfile.read(min(1024*1024,remaining))
                        if not chunk:raise IOError('Incomplete upload')
                        f.write(chunk);digest.update(chunk);remaining-=len(chunk)
                    f.flush();os.fsync(f.fileno())
                if stop_requested(): raise TimeoutError()
                os.link(tmp,dest)
                self.server.done=True
                print('UPLOAD_OK:',dest,'bytes=',size,'sha256=',digest.hexdigest(),flush=True)
                self.reply(200,'Upload voltooid!\nSHA256: '+digest.hexdigest())
            except OSError:
                self.reply(409,'Upload niet opgeslagen; bestand bestaat mogelijk al of verbinding is verbroken')
            finally:os.unlink(tmp)
    # Serial handling avoids simultaneous file readers sharing the same descriptor.
    server=http.server.HTTPServer((ip,0),Handler)
    server.timeout=1;server.done=False;server.closed_by_user=False
    try:
        with server:
            if control is not None: control.phase('ready')
            print('TRANSFER_URL:',f'http://{ip}:{server.server_port}{route}',flush=True)
            print('TRANSFER_READY:',cfg['mode'],'TTL=',cfg['minutes'],flush=True)
            while not stop_requested() and not server.done and not server.closed_by_user and time.monotonic()<deadline:server.handle_request()
    finally:
        for f,_,_ in opened.values():f.close()
    print('TRANSFER_CLOSED',flush=True)
    stopped=server.closed_by_user or stop_requested()
    reason='owner_request' if stopped else 'transfer_complete' if server.done else 'expired'
    print('TRANSFER_CLOSE_REASON:',reason,flush=True)
    if not upload:
        # Exact entry indices, measured writes and hashes; no claim that the
        # browser received or persisted bytes. Repeat downloads keep the latest
        # completed server-write observation for each entry.
        print('TRANSFER_EVIDENCE:',json.dumps({"schema":1,"reason":reason,
              "requested":len(completion.keys),"served":[completion.evidence[k] for k in sorted(completion.evidence,key=int)],
              "client_receipt":"unverified"},separators=(',',':')),flush=True)
    if upload and not server.done:raise SystemExit('No completed upload')
    if not upload and stopped and not completion.complete:
        raise SystemExit('Session closed before all approved entries were served')
    if not upload and auto_close:
        print('DOWNLOAD_SERVER_WRITES:',len(completion.served),'/',len(completion.keys),'client_receipt=unverified',flush=True)
        if not completion.complete:raise SystemExit('Not all approved entries were served before closure')

if __name__=='__main__':main()
