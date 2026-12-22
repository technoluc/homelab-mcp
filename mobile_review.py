"""Optional owner-only web approval fallback. No public approval bearer links.
Uses the existing Authentik provider with a separate exact redirect URI.
Custom HTTP routes are deliberately independent of MCP bearer authorization.
"""
import base64, hashlib, hmac, html, json, os, re, secrets, time
from urllib.parse import urlencode, parse_qs
import httpx
from starlette.responses import HTMLResponse, RedirectResponse, JSONResponse, Response
from auth_config import required, https_url, owner_verifier, SCOPES
import core
import shell_transport
import latency_ops
import action_intent

COOKIE='__Secure-homelab-review'
LOGIN_COOKIE='__Secure-homelab-login'
ID=re.compile(r'[A-Za-z0-9_-]{32}\Z')
SECRET=re.compile(r'[A-Za-z0-9_-]{43}\Z')
HEADERS={'Cache-Control':'no-store','Pragma':'no-cache','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}
def enabled():
    return os.getenv('WEB_APPROVALS_ENABLED','false').lower()=='true'
def origin():
    return https_url('PUBLIC_URL').rstrip('/')
def review_url(token):
    if not ID.fullmatch(token): raise ValueError('Invalid action ID')
    return origin()+'/approvals/'+token
def after_login_url(token):
    # An owner web upload slot returns to its upload page; everything else to review.
    try:
        import web_upload  # absent from the fixture preview images
    except ImportError:
        return review_url(token)
    if web_upload.is_slot(token): return web_upload.slot_url(token)
    try:
        import secret_entry
    except ImportError:
        return review_url(token)
    if secret_entry.is_slot(token): return secret_entry.slot_url(token)
    try:
        import secret_sinks
    except ImportError:
        return review_url(token)
    return secret_sinks.slot_url(token) if secret_sinks.is_slot(token) else review_url(token)
def callback_url():
    return origin()+'/approvals/callback'
def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()
def tables(db):
    db.execute('CREATE TABLE IF NOT EXISTS web_login (state_hash TEXT PRIMARY KEY, verifier TEXT NOT NULL, action_id TEXT NOT NULL, expires INTEGER NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS web_review_sessions (session_hash TEXT PRIMARY KEY, csrf_secret TEXT NOT NULL, expires INTEGER NOT NULL, action_id TEXT NOT NULL, decided INTEGER NOT NULL DEFAULT 0)')
def clean(db):
    now=int(time.time())
    db.execute('DELETE FROM web_login WHERE expires<=?',(now,))
    db.execute('DELETE FROM web_review_sessions WHERE expires<=?',(now,))
def begin_login(action_id):
    if not ID.fullmatch(action_id): raise ValueError('Invalid action')
    state=secrets.token_urlsafe(32)
    verifier=secrets.token_urlsafe(32)
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    with core.transaction() as db:
        tables(db);clean(db)
        db.execute('INSERT INTO web_login VALUES (?,?,?,?)',(digest(state),verifier,action_id,int(time.time())+300))
    query=urlencode({'response_type':'code','client_id':required('OIDC_CLIENT_ID'),'redirect_uri':callback_url(),'scope':' '.join(SCOPES),'state':state,'code_challenge':challenge,'code_challenge_method':'S256'})
    return state,https_url('OIDC_AUTH_URL')+'?'+query
def consume_login(state,cookie):
    if not state or not cookie or not SECRET.fullmatch(state) or not hmac.compare_digest(state,cookie): raise ValueError('Invalid login state')
    with core.transaction() as db:
        tables(db)
        db.execute('BEGIN IMMEDIATE')
        clean(db)
        row=db.execute('SELECT verifier,action_id FROM web_login WHERE state_hash=?',(digest(state),)).fetchone()
        if not row: raise ValueError('Login expired or used')
        db.execute('DELETE FROM web_login WHERE state_hash=?',(digest(state),))
    return row
def create_session(expires,token):
    if not ID.fullmatch(token): raise ValueError('Invalid session target')
    ttl=min(300,int(expires)-int(time.time()))
    if ttl<=0: raise ValueError('Expired token')
    sid=secrets.token_urlsafe(32)
    with core.transaction() as db:
        tables(db);clean(db)
        db.execute('INSERT INTO web_review_sessions VALUES (?,?,?,?,0)',(digest(sid),secrets.token_urlsafe(32),int(time.time())+ttl,token))
    return sid,ttl
def csrf_for(secret,token,fingerprint=None):
    material=token+(':'+fingerprint if fingerprint else '')
    return hmac.new(secret.encode(),material.encode(),hashlib.sha256).hexdigest()
def session(sid,token):
    if not sid or not SECRET.fullmatch(sid): return None
    with core.transaction() as db:
        tables(db)
        row=db.execute('SELECT csrf_secret,expires,decided FROM web_review_sessions WHERE session_hash=? AND action_id=? AND expires>?',(digest(sid),token,int(time.time()))).fetchone()
    return row
def web_decide(sid,token,csrf,decision):
    """Only HTTP route calls this, never MCP. Atomically check session + action."""
    if not sid or not SECRET.fullmatch(sid) or not ID.fullmatch(token) or decision not in ('approve','reject'):
        raise ValueError('Invalid review')
    with core.transaction() as db:
        tables(db)
        db.execute('BEGIN IMMEDIATE')
        s=db.execute('SELECT csrf_secret FROM web_review_sessions WHERE session_hash=? AND action_id=? AND decided=0 AND expires>?',(digest(sid),token,int(time.time()))).fetchone()
        _,fingerprint=core._approval_fingerprint(db,token)
        fingerprint=core.queue_policy.fingerprint(db,token,fingerprint)
        if not s or not isinstance(csrf,str) or not hmac.compare_digest(csrf_for(s[0],token,fingerprint),csrf):
            raise ValueError('Invalid review session or CSRF')
        row=db.execute('SELECT state,expires FROM actions WHERE id=?',(token,)).fetchone()
        if not row or row[0]!='pending' or row[1]<=time.time(): raise ValueError('Action expired or already decided')
        db.execute('CREATE TABLE IF NOT EXISTS approval_tokens (id TEXT PRIMARY KEY, digest TEXT NOT NULL)')
        db.execute('DELETE FROM approval_tokens WHERE id=?',(token,))
        core.queue_policy.transition(db,token,decision,channel='web_review')
        if decision=='approve':
            latency_ops.enqueue(db,token)
        # Preserve read-only status access to this exact action until expiry.
        db.execute('UPDATE web_review_sessions SET decided=1 WHERE session_hash=?',(digest(sid),))
    return {'state':'queued' if decision=='approve' else 'rejected'}

def esc(v):
    return html.escape(str(v),quote=True)
def safe_text(v):
    return esc(re.sub(r'[\x00-\x08\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069]',lambda m:'\\u%04x'%ord(m[0]),str(v)))
def shell_scope_html(p, page_value=None):
    """Display exact stored script bytes; navigation never changes the reviewed action."""
    raw,pages=shell_transport.review_pages(p['script'])
    if not pages or p.get('script_bytes',len(raw))!=len(raw):
        raise ValueError('Full script unavailable')
    if page_value=='all' or len(pages)==1 and page_value in (None,'1'):
        body='<p>Volledig ontvangen script · '+esc(len(raw))+' bytes.</p><pre><code>'+safe_text(raw.decode('utf-8'))+'</code></pre>'
        if len(pages)>1: body+='<p><a href="?script_page=1">Terug naar pagina’s</a></p>'
        return body
    if page_value is None: page_value='1'
    if not re.fullmatch(r'[1-9][0-9]{0,15}',page_value): raise ValueError('Invalid script page')
    index=int(page_value)-1
    if not 0<=index<len(pages): raise ValueError('Invalid script page')
    start,end=pages[index]
    nav=[]
    if index: nav.append('<a href="?script_page='+str(index)+'">‹ Vorige</a>')
    if index+1<len(pages): nav.append('<a href="?script_page='+str(index+2)+'">Volgende ›</a>')
    nav.append('<a href="?script_page=all">Toon volledig script</a>')
    return ('<p>Scriptdeel '+esc(index+1)+' / '+esc(len(pages))+' · bytes '+esc(start+1)+'–'+esc(end)+' van '+esc(len(raw))+'. Dit is niet het volledige script; lees alle pagina’s.</p>'
            '<pre><code>'+safe_text(raw[start:end].decode('utf-8'))+'</code></pre><p>'+' · '.join(nav)+'</p>')


def batch_scope_html(p):
    # Presentation only; the server-side binding and CSRF remain authoritative.
    raw=p.get('script','')
    fp=p.get('batch_fingerprint','')
    try:
        if not re.fullmatch(r'[a-f0-9]{64}',fp) or not raw.startswith('SHA-256: '+fp+'\n'):
            raise ValueError('scope')
        plan=json.loads(raw.split('\n',1)[1])
        if plan['schema']!=1 or not 1<=len(plan['steps'])<=8:
            raise ValueError('scope')
        rows=[]
        for i,step in enumerate(plan['steps'],1):
            service=step['service']
            rows.append('<h3>'+esc(str(i)+'. '+service['name']+' · '+step['host'])+'</h3><p>Stack-ID: '+esc(step['uuid'])+'</p><p>Databasecontainers: '+esc(', '.join(service['databases']) or 'geen afzonderlijke')+'</p>')
            images={x['image']:x['status'] for x in step['cup']}
            for c in step['before']:
                label={'update_available':'update beschikbaar','up_to_date':'actueel'}[images[c['tag']]]
                rows.append('<p>'+esc(c['name']+' · '+c['tag']+' · '+label+' · '+c['health'])+'</p>')
        return '<h2>Betrokken stacks</h2>'+''.join(rows)+'<p>SHA-256: '+esc(fp)+'</p><details><summary>Volledig batchplan en verificatiegegevens</summary><pre>'+safe_text(raw)+'</pre></details>'
    except (ValueError,TypeError,KeyError,AttributeError):
        return '<pre>'+safe_text(raw)+'</pre>'

BATCH_IMPACT_NL='Volledige Compose-stacks kunnen herstarten, inclusief databases; verweesde containers kunnen worden verwijderd. Geen automatische rollback. Registry-digests zijn niet vastgezet of onafhankelijk geverifieerd. Stop bij de eerste mislukte of onzekere stap.'

def page(body,status=200,refresh=False,approval_form=False):
    # no-referrer makes a normal browser form POST send Origin: null.
    # Only the decision form uses origin-only referrers; keep the exact-origin
    # POST guard and CSRF/session checks unchanged. Never disclose action paths.
    headers={**HEADERS,'Referrer-Policy':'strict-origin'} if approval_form else HEADERS
    return HTMLResponse('<!doctype html><html lang="nl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'+('<meta http-equiv="refresh" content="3">' if refresh else '')+'<title>Homelab · Goedkeuring</title><style>html{color-scheme:light dark}body{font:16px system-ui;margin:0;padding:18px;max-width:720px;margin-inline:auto}h1{font-size:22px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#8882;border-radius:10px;padding:12px}button,a.button{display:inline-block;font:inherit;min-height:48px;padding:10px 14px;border:1px solid #888;border-radius:10px;margin:5px;text-decoration:none}button.primary{background:#186a42;color:white}p{overflow-wrap:anywhere}h1{font-size:19px;line-height:1.3;margin:0 0 4px}.sub,.k{color:#888;font-size:14px;margin:0 0 10px}.badge{display:inline-block;font-size:13px;font-weight:600;border:1px solid currentColor;border-radius:999px;padding:1px 9px;vertical-align:2px;color:#b45309}.badge[data-tone=high]{color:#dc2626}.badge[data-tone=change]{color:#2563eb}.badge[data-tone=low]{color:#16a34a}.warn{list-style:none;padding:8px 12px;margin:10px 0;border:1px solid #d9770666;background:#f59e0b1f;border-radius:10px}.ai{border-left:2px dashed #8886;padding-left:10px}.tag{font-size:12px;border:1px dashed #8888;border-radius:999px;padding:0 7px;color:#888}pre{max-height:16em;overflow:auto;font-size:14px}.decide{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:12px 0}.decide button{margin:0;width:100%}details{margin-top:8px}summary{min-height:44px;line-height:44px;cursor:pointer;color:#888}</style><body>'+body+'</body></html>',status_code=status,headers=headers)
def redirect(url):
    return RedirectResponse(url,status_code=303,headers=HEADERS)
def cookie(response,key,value,ttl):
    response.set_cookie(key,value,max_age=ttl,secure=True,httponly=True,samesite='lax',path='/approvals')
def clear_cookie(response,key):
    response.delete_cookie(key,path='/approvals',secure=True,httponly=True,samesite='lax')
def gate():
    if not enabled(): return page('<h1>Mobiele webfallback uitgeschakeld</h1>',404)
def deny():
    return page('<h1>Geen toegang of sessie verlopen</h1><p>Ga terug naar de chat en open het verzoek opnieuw.</p>',403)
SESSION_MINUTES=5
def session_expired(token=None):
    # The review session (not the card) ended: nothing was decided. Reveal nothing about the
    # action to a requester without a valid session; the link only restarts the owner login.
    again=('<p><a class="button" href="/approvals/'+esc(token)+'">Opnieuw inloggen en beoordelen</a></p>') if token and ID.fullmatch(token) else ''
    return page('<h1>Reviewsessie verlopen · niets beslist</h1><p>Een reviewsessie geldt '+str(SESSION_MINUTES)+' minuten na het inloggen. '
                'Je keuze is niet verwerkt. Open het verzoek opnieuw om in te loggen; is de kaart zelf inmiddels verlopen, '
                'dan zie je dat na het inloggen.</p>'+again,403)
def not_processed(token):
    # Same refusal (403) as before; only says plainly that nothing was decided here.
    return page('<h1>Keuze niet verwerkt · niets beslist</h1><p>De kaart is verlopen, elders al beslist of het formulier is niet meer geldig. '
                'Bekijk de actuele status.</p><p><a class="button" href="/approvals/'+esc(token)+'">Actuele status</a></p>',403)
def login_failed():
    return page('<h1>Inloggen niet voltooid · niets beslist</h1><p>Het inloggen duurde langer dan '+str(SESSION_MINUTES)+' minuten of is mislukt. '
                'Open de goedkeuringslink uit de chat opnieuw.</p>',403)

def register(mcp, scope_guard=None, title_prefix=''):
    # Optional fixed runtime scope (fixture preview). Production remains unchanged.
    def checked(token):
        if scope_guard is not None:
            scope_guard(token)

    @mcp.custom_route('/approvals/callback',methods=['GET'])
    async def oauth_callback(request):
        if (r:=gate()) is not None: return r
        try:
            verifier,token=consume_login(request.query_params.get('state'),request.cookies.get(LOGIN_COOKIE))
            code=request.query_params.get('code')
            if not code or len(code)>8192: raise ValueError('Missing code')
            async with httpx.AsyncClient(timeout=15,follow_redirects=False) as client:
                reply=await client.post(https_url('OIDC_TOKEN_URL'),data={'grant_type':'authorization_code','code':code,'redirect_uri':callback_url(),'client_id':required('OIDC_CLIENT_ID'),'client_secret':required('OIDC_CLIENT_SECRET'),'code_verifier':verifier})
                reply.raise_for_status()
                access=reply.json()['access_token']
            verified=await owner_verifier().verify_token(access)
            if verified is None: raise ValueError('Wrong owner')
            expires=getattr(verified,'expires_at',None) or getattr(verified,'claims',{}).get('exp')
            if not expires: raise ValueError('Missing expiry')
            checked(token)  # Only after successful owner verification.
            sid,ttl=create_session(expires,token)
            r=redirect(after_login_url(token))
            cookie(r,COOKIE,sid,ttl);clear_cookie(r,LOGIN_COOKIE)
            return r
        except Exception:
            r=login_failed();clear_cookie(r,LOGIN_COOKIE);return r

    @mcp.custom_route('/approvals/{action_id}',methods=['GET'])
    async def review(request):
        if (r:=gate()) is not None: return r
        token=request.path_params['action_id']
        if not ID.fullmatch(token): return page('<h1>Ongeldig verzoek</h1>',404)
        sid=request.cookies.get(COOKIE)
        s=session(sid,token)
        if not s:
            state,url=begin_login(token)
            r=redirect(url);cookie(r,LOGIN_COOKIE,state,300);return r
        try:
            checked(token)  # Only after an action-bound owner session.
            a=core.status(token)
            if a['state']=='pending' and a['expires']>time.time() and not s[2]:
                p=core.pending_approval(token)
                queue_terms,review_fingerprint=core.review_queue(token)
                command=p.get('script') or ('docker '+p['action']+' '+p.get('container',''))
                affected=''
                if p.get('before'):
                    affected='<p class="k">Betrokken containers</p><pre>'+safe_text(json.dumps(p['before'],ensure_ascii=False,indent=2))+'</pre>'
                batch=p['action']=='coolify_batch_update'
                scope=batch_scope_html(p) if batch else shell_scope_html(p,request.query_params.get('script_page')) if p['action']=='shell' else '<pre>'+safe_text(command)+'</pre>'
                details=''
                if p.get('shell_fingerprint'):
                    details+='<p>Geverifieerd tijdelijk scriptbestand · '+safe_text(p['script_interpreter'])+' · '+safe_text(p['script_bytes'])+' bytes · SHA-256 '+safe_text(p['script_sha256'])+'. Stdin gesloten; $0 verwijst naar het tijdelijke bestand.</p>'
                details+=shell_timing_html(p)
                if p.get('renewed_from'): details+='<p>Nieuwe kaart voor verlopen actie: '+esc(p['renewed_from'])+'. Afzonderlijke goedkeuring vereist.</p>'
                risk='disruptive / multiple entire Coolify stacks' if batch else core.risk_for(p)
                impact=BATCH_IMPACT_NL if batch else p.get('impact','Controleer het volledige commando.')
                details+='<p>Na jouw goedkeuring mag de opdracht maximaal '+esc(queue_terms['queue_seconds'])+' seconden in de wachtrij staan voordat de uitvoering start. De huidige kaartvervaltijd blijft ongewijzigd.</p>'
                details+=affected+'<p class="k">Actie-ID: '+esc(token)+'</p>'
                details+='<p class="k">Deze reviewsessie loopt tot '+esc(time.strftime('%H:%M:%S UTC',time.gmtime(s[1])))+'; de kaart zelf tot '+esc(time.strftime('%H:%M UTC',time.gmtime(a['expires'])))+'.</p>'
                form='<form method="post" action="/approvals/'+esc(token)+'/decision" class="decide"><input type="hidden" name="csrf" value="'+esc(csrf_for(s[0],token,review_fingerprint))+'"><button name="decision" value="reject">Afwijzen</button><button class="primary" name="decision" value="approve">Goedkeuren</button></form>'
                return page(review_html(title_prefix+p.get('title','Opdracht goedkeuren'),p,risk,impact,shell_review_notes(p,token),scope,form,details),approval_form=True)
            progress=core.job_status(token)
            batch_scope=''
            if a['action']=='coolify_batch_update':
                from batch_ops import review as batch_review
                with core.transaction() as db: plan=core._batch_binding(db,token)
                batch_scope=batch_scope_html(batch_review(token,plan))+'<h2>Per stack</h2><pre>'+safe_text(json.dumps(progress.get('details',{}).get('batch',[]),ensure_ascii=False,indent=2))+'</pre>'
            withdraw=''
            if progress['state']=='queued':
                # Owner withdrawal before a worker claims it; same rule as the widget control.
                withdraw=('<form method="post" action="/approvals/'+esc(token)+'/withdraw"><input type="hidden" name="csrf" value="'+esc(csrf_for(s[0],token,'withdraw'))+'">'
                          '<button name="decision" value="withdraw">Intrekken vóór uitvoering</button></form>'
                          '<p>Intrekken kan alleen zolang de opdracht nog wacht; lopend werk wordt hiermee niet gestopt.</p>')
            return page('<h1>'+esc(title_prefix+'Uitvoeringsstatus')+'</h1>'+job_status_summary_html(progress)+withdraw+batch_scope+'<pre>'+safe_text(progress.get('logs',''))+'</pre><pre>'+safe_text(json.dumps(progress.get('result'),ensure_ascii=False,indent=2))+'</pre><p><a class="button" href="/approvals/'+esc(token)+'">Status vernieuwen</a></p>'+('' if progress['state'] in ('rejected','expired') else '<p>Ga terug naar je chat (ChatGPT, Claude of Codex) voor het eindrapport.</p>'),refresh=progress['state']=='executing',approval_form=bool(withdraw))
        except ValueError: return page('<h1>Verzoek niet beschikbaar</h1>',404)

    @mcp.custom_route('/approvals/{action_id}/decision',methods=['POST'])
    async def decision_route(request):
        if (r:=gate()) is not None: return r
        # Exact same-origin POST only; no GET, JSON API or cross-origin CORS.
        if request.headers.get('origin')!=origin() or request.headers.get('content-type','').split(';')[0]!='application/x-www-form-urlencoded': return deny()
        try:
            length=request.headers.get('content-length')
            if not length or not 0<int(length)<=2048: return deny()
            raw=await request.body()
            if len(raw)>2048: return deny()
            form=parse_qs(raw.decode(),strict_parsing=True)
            if set(form)!={'csrf','decision'} or any(len(v)!=1 for v in form.values()): return deny()
            token=request.path_params['action_id']
            if not ID.fullmatch(token): return deny()
            current=session(request.cookies.get(COOKIE),token)
            if not current: return session_expired(token)
            if current[2]: return not_processed(token)  # already decided in this session
            if scope_guard is not None:
                checked(token)
            try:
                web_decide(request.cookies.get(COOKIE),token,form['csrf'][0],form['decision'][0])
            except ValueError:
                # Valid owner session, but the card expired, was decided elsewhere or the form is stale.
                return not_processed(token)
            return redirect(review_url(token))
        except (ValueError,UnicodeError): return deny()

    @mcp.custom_route('/approvals/{action_id}/withdraw',methods=['POST'])
    async def withdraw_route(request):
        if (r:=gate()) is not None: return r
        if request.headers.get('origin')!=origin() or request.headers.get('content-type','').split(';')[0]!='application/x-www-form-urlencoded': return deny()
        try:
            length=request.headers.get('content-length')
            if not length or not 0<int(length)<=2048: return deny()
            raw=await request.body()
            if len(raw)>2048: return deny()
            form=parse_qs(raw.decode(),strict_parsing=True)
            if set(form)!={'csrf','decision'} or any(len(v)!=1 for v in form.values()) or form['decision'][0]!='withdraw': return deny()
            token=request.path_params['action_id']
            if not ID.fullmatch(token): return deny()
            s=session(request.cookies.get(COOKIE),token)
            if not s or not hmac.compare_digest(csrf_for(s[0],token,'withdraw'),form['csrf'][0]): return deny()
            checked(token)
            web_withdraw(token)
            return redirect(review_url(token))
        except (ValueError,UnicodeError): return deny()


def web_withdraw(token):
    """Owner-session withdrawal of a queued, unclaimed action. Never stops active work."""
    import transfer_control
    a=core.status(token)
    if a['state']!='queued': raise ValueError('Not withdrawable')
    offer,nonce=transfer_control.offer_action(core.transaction,token)
    if nonce is None or offer.get('expected_state')!='queued': raise ValueError('Not withdrawable')
    result=transfer_control.confirm_action(core.transaction,token,nonce,channel='web_review')
    if result.get('status')!='cancelled_before_execution': raise ValueError('Not withdrawable')
    return result


def shell_timing_html(p):
    if p.get('action')!='shell':
        return ''
    seconds=core.shell_transport.validate_timeout(p.get('timeout'))
    return '<p>Maximale SSH-wachttijd: '+esc(seconds)+' seconden. Bij SSH-timeout is remote processtop niet bevestigd.</p>'


# Presentation only: mirrors the Dutch labels in approval.html. Source status,
# scheduler evidence and raw logs/results are never changed or hidden.
STATUS_LABELS_NL={'pending':'Wacht op jouw goedkeuring','queued':'Goedgekeurd · wacht op uitvoering','executing':'Bezig met uitvoeren','succeeded':'Uitvoering geslaagd','failed_or_unknown':'Mislukt of resultaat onzeker','rejected':'Afgewezen · niet uitgevoerd','expired':'Verlopen · niet uitgevoerd'}
STAGE_LABELS_NL={'preflight':'Doel en huidige containers controleren','starting':'Coolify-update aanvragen','deployment':'Coolify-deployment volgen','verifying':'Containers, healthchecks en images verifiëren','verified':'Runtime geverifieerd','configuring':'Environment opslaan','creating':'Applicatie aanmaken in Coolify','awaiting_secrets':'Wacht op jouw geheimen via secret-link','deleting':'Applicatie verwijderen','running':'Opdracht uitvoeren','completed':'Afgerond'}
SCHEDULER_REASONS_NL={'worker_capacity':'Alle uitvoeringsplaatsen bezet','active_conflict':'Wacht op een conflicterende actieve taak of workflow','earlier_conflict':'Wacht op een eerdere conflicterende taak of workflow','earlier_ready':'Een eerdere taak is eerst aan de beurt','ready_for_claim':'Geen wachtrijblokkade waargenomen','queue_expired':'Starttermijn verstreken; wacht op verwerking','executing':'Uitvoering geregistreerd'}

def _count(v,minimum):
    return type(v) is int and v>=minimum

def scheduler_message_nl(s):
    """Same acceptance rules as approval.html schedulerMessage; invalid evidence shows nothing."""
    q=s.get('scheduler')
    state=s.get('state')
    if not isinstance(q,dict) or q.get('state')!=state or state not in ('queued','executing') or q.get('coverage')!='ledger_and_config_not_worker_liveness':
        return ''
    if not (_count(q.get('worker_capacity'),1) and _count(q.get('active_count'),0) and _count(q.get('queued_count'),0)):
        return ''
    reason=q.get('reason')
    if not isinstance(reason,str) or reason not in SCHEDULER_REASONS_NL or (state=='executing')!=(reason=='executing'):
        return ''
    return SCHEDULER_REASONS_NL[reason]+' · '+str(q['active_count'])+'/'+str(q['worker_capacity'])+' actief · '+str(q['queued_count'])+' in wachtrij'

def _nl_int(n):
    return format(n,',').replace(',','.')

def native_export_message_nl(s):
    """Same acceptance rules as approval.html nativeExportProgress."""
    details=s.get('details')
    p=details.get('native_export_progress') if isinstance(details,dict) else None
    if s.get('state')!='executing' or s.get('action')!='file_download' or not isinstance(p,dict):
        return ''
    received,total,phase=p.get('received_bytes'),p.get('total_bytes'),p.get('phase')
    if not (_count(received,0) and _count(total,0)) or total<received:
        return ''
    if phase not in ('receiving','verifying') or (phase=='verifying' and received!=total):
        return ''
    text='Ontvangen '+_nl_int(received)+' / '+_nl_int(total)+' bytes'
    return text+(' · bron en integriteit controleren' if phase=='verifying' else ' · nog niet geverifieerd')

# Mirrors REPORT_LABELS in the native Control Center task rows. Report
# bookkeeping never proves delivery; no label claims receipt.
REPORT_LABELS_NL={'not_requested':'Geen chatmelding aangevraagd','requested':'Chatmelding aangevraagd, ontvangst niet bevestigd','accepted_unconfirmed':'Chatmelding door client aangenomen, ontvangst niet bevestigd','failed_or_unconfirmed':'Chatmelding mislukt of onbevestigd','unsupported':'Chatmelding niet ondersteund door client','legacy_unconfirmed':'Oudere chatmelding, ontvangst niet bevestigd'}
APPROVED_STATES=('queued','executing','succeeded','failed_or_unknown','expired')
TERMINAL_REPORT_STATES=('succeeded','failed_or_unknown','rejected','expired')

def approved_message_nl(s):
    """Recorded approval moment from details.queue_review; absent or inconsistent evidence shows nothing."""
    details=s.get('details')
    q=details.get('queue_review') if isinstance(details,dict) else None
    if s.get('state') not in APPROVED_STATES or not isinstance(q,dict):
        return ''
    approved,deadline=q.get('approved_at'),q.get('queue_expires')
    if type(approved) is not int or not 0<approved<=time.time():
        return ''
    if deadline is not None and (type(deadline) is not int or deadline<approved):
        return ''
    return 'goedgekeurd om '+time.strftime('%Y-%m-%d %H:%M UTC',time.gmtime(approved))

def report_message_nl(s):
    """Terminal rows only; old status without a report object stays unchanged."""
    report=s.get('report')
    if s.get('state') not in TERMINAL_REPORT_STATES or not isinstance(report,dict):
        return ''
    state=report.get('state')
    return REPORT_LABELS_NL[state] if isinstance(state,str) and state in REPORT_LABELS_NL else 'Meldstatus onbekend'

def job_status_summary_html(s):
    """Escaped Dutch status summary for the web fallback; defensive for old or partial status."""
    s=s if isinstance(s,dict) else {}
    state,stage=s.get('state'),s.get('stage')
    known=isinstance(state,str) and state in STATUS_LABELS_NL
    parts=[STATUS_LABELS_NL[state] if known else 'Status onbekend · controleer de ruwe gegevens hieronder']
    stage_label=STAGE_LABELS_NL.get(stage) if isinstance(stage,str) else None
    if known and stage_label and state in ('executing','failed_or_unknown'):
        parts.append(stage_label)
    for extra in (scheduler_message_nl(s),native_export_message_nl(s),approved_message_nl(s)):
        if extra: parts.append(extra)
    expires=s.get('expires')
    q=s.get('scheduler')
    expired_reason=isinstance(q,dict) and q.get('reason')=='queue_expired' and bool(scheduler_message_nl(s))
    if state=='queued' and type(expires) in (int,float) and 0<expires<253402300800 and not expired_reason:
        parts.append('start vóór '+time.strftime('%Y-%m-%d %H:%M UTC',time.gmtime(expires)))
    report=report_message_nl(s)
    if report: parts.append(report)
    raw='Technische status: '+safe_text(state if state is not None else '—')+' · '+safe_text(stage if stage is not None else '—')
    return '<p>'+esc(' · '.join(parts))+'</p><p><small>'+raw+'</small></p>'


def review_identity_label(p):
    if p['host'] in core.NAS_HOSTS:
        return 'QNAP admin/root (UID 0)'
    if p['action'] in ('coolify_update','coolify_batch_update','coolify_provision','coolify_app_config','coolify_app_lifecycle'):
        return 'Coolify-beheer'
    if p.get('elevated') or ((p['action'] in core.ACTIONS or p['action']=='container_remove') and core.docker_needs_sudo(p['host'])):
        return 'sudo/root'
    return 'normale gebruiker'


# Same Dutch risk labels as approval.html riskLabels (parity is tested).
RISK_LABELS_NL={'change / binary upload to approved inbox':'Wijziging – bestand uploaden','sensitive / export approved file':'Gevoelig – bestand exporteren','sensitive / temporary Tailscale transfer':'Gevoelig – tijdelijke bestandsoverdracht','low':'Laag – veilige diagnostiek','change':'Wijziging – container starten','disruptive':'Verstorend – container stoppen of herstarten','disruptive / entire Coolify service stack':'Verstorend – volledige Coolify-service','disruptive / multiple entire Coolify stacks':'Verstorend – meerdere volledige Coolify-stacks','wijziging / Proxmox-gast starten':'Wijziging – Proxmox-gast starten','wijziging / nieuwe Proxmox-VM aanmaken':'Wijziging – nieuwe Proxmox-VM aanmaken','onderbreking / Proxmox-gast':'Verstorend – Proxmox-gast afsluiten of herstarten','hoog / Proxmox-gast hard stoppen':'Hoog – Proxmox-gast hard stoppen (risico op gegevensverlies)','change / Coolify application provisioning':'Wijziging – Coolify-applicatie aanmaken','change / create public DNS record':'Wijziging – publiek DNS-record aanmaken','disruptive / Coolify application provisioning and deployment':'Verstorend – Coolify-applicatie aanmaken en deployen','destructive / delete Coolify application':'Hoog – Coolify-applicatie verwijderen (data blijft bewaard)','high / delete Coolify application and its data':'Hoog – Coolify-applicatie en haar data verwijderen','high / arbitrary shell':'Hoog – vrije shellopdracht'}


def risk_label(risk):
    return RISK_LABELS_NL.get(risk,'Onbekend – controle vereist')


def risk_tone(risk):
    r=risk_label(risk).lower()
    return 'high' if r.startswith(('hoog','onbekend')) else 'change' if r.startswith('wijziging') else 'low' if r.startswith('laag') else 'mid'


def shell_review_notes(p,token):
    """Visible warnings and the short unverified AI goal for a shell card.

    Presentation only: the same backend signals as the widget. A failure to
    derive them never hides the script, it only omits these notes.
    """
    if p.get('action')!='shell' or not isinstance(p.get('script'),str):
        return ''
    try:
        basis=action_intent.shell_basis(p['host'],p['script'],bool(p.get('elevated')),action_intent.load(token))
    except Exception:
        return ''
    out=''
    e=basis.get('ai_expectation')
    if e and e.get('source')=='ai' and e.get('verified') is False and isinstance(e.get('purpose'),str):
        out+='<p class="ai"><span class="tag">AI · niet geverifieerd</span> '+safe_text(e['purpose'])+'</p>'
    warn=['Tegenstrijdig: '+c for c in basis.get('conflicts',[])]+['Bevat mogelijk: '+x for x in basis['facts'].get('signals',[])]
    try:
        same=core.identical_pending_shell(token,p['host'],p['script'],bool(p.get('elevated')))
    except Exception:
        same=[]
    if same:
        warn.append('Er staat al '+('een identieke openstaande actie' if len(same)==1 else str(len(same))+' identieke openstaande acties')+' klaar ('+', '.join(x[:8]+'…' for x in same)+'). Keur alleen goed wat je echt wilt uitvoeren; elke kaart voert apart uit.')
    if warn:
        out+='<ul class="warn">'+''.join('<li>⚠ '+safe_text(w)+'</li>' for w in warn)+'</ul>'
    return out


def review_html(title,p,risk,impact,notes,scope,form,details):
    """Compact review: essentials and the decision first, technical data folded."""
    return ('<h1>'+esc(title)+' <span class="badge" data-tone="'+risk_tone(risk)+'">'+esc(risk_label(risk))+'</span></h1>'
            '<p class="sub">'+esc(p['host'])+' · '+review_identity_label(p)+'</p>'
            +notes+'<p>'+esc(impact)+'</p>'+scope+form
            +'<details><summary>Details en technische gegevens</summary>'+details+'</details>')
