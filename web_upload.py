"""Owner-only web upload slots for clients without a native file parameter.

Codex, Claude Code and Claude chats cannot attach a file the way ChatGPT does.
A slot fixes host and destination when the authenticated MCP owner creates it;
the owner then signs in with the existing Authentik web-review flow and sends
exactly one file. The bytes are staged locally with the existing native upload
policy and become an ordinary pending ``file_upload`` action, so the remote
write still needs the original human approval. Nothing on the page can change
host, path or filename, and no remote command runs before approval.
"""
import hmac
import secrets
import time

import anyio
import anyio.from_thread
from starlette.responses import JSONResponse

import core
import file_ops
import mobile_review as mr

SLOT_SECONDS = 600
UPLOAD_PATH = '/approvals/upload/'


def tables(db):
    db.execute('CREATE TABLE IF NOT EXISTS web_upload_slots (id TEXT PRIMARY KEY, host TEXT NOT NULL, '
               'name TEXT NOT NULL, path TEXT, expires INTEGER NOT NULL, state TEXT NOT NULL, action_id TEXT)')


def slot_url(slot_id):
    if not mr.ID.fullmatch(slot_id):
        raise ValueError('Invalid upload slot')
    return mr.origin() + UPLOAD_PATH + slot_id


def create(host, destination_name=None, destination_path=None):
    """Reserve one upload for an exact host and destination. Local only, no remote effect."""
    if not mr.enabled():
        raise ValueError('Owner web upload requires WEB_APPROVALS_ENABLED=true; use the native file parameter or file_upload_page')
    if destination_name is None and destination_path is None:
        raise ValueError('Specify destination_name or destination_path')
    name, path = file_ops.upload_target(host, {}, destination_name, destination_path)
    slot_id = secrets.token_urlsafe(24)
    expires = int(time.time()) + SLOT_SECONDS
    with core.transaction() as db:
        tables(db)
        db.execute('DELETE FROM web_upload_slots WHERE expires<=? AND state!=?', (int(time.time()) - 86400, 'staged'))
        db.execute('INSERT INTO web_upload_slots VALUES (?,?,?,?,?,?,NULL)', (slot_id, host, name, path, expires, 'open'))
    destination = path or '~/homelab-transfers/' + name
    return {'slot_id': slot_id, 'state': 'awaiting_upload', 'host': host, 'destination': destination,
            'expires': expires, 'upload_url': slot_url(slot_id),
            'next_step': ('Show upload_url to the owner as a clickable link. The owner signs in with Authentik and '
                          'selects one file; the page cannot change host or destination. Then call '
                          'file_upload_link_status with slot_id (timeout up to 50) until state is staged; it returns '
                          'the pending file_upload action, which still needs the original human approval. '
                          'Never treat the upload itself as approval.')}


def lookup(slot_id):
    if not isinstance(slot_id, str) or not mr.ID.fullmatch(slot_id):
        raise ValueError('Invalid upload slot')
    with core.transaction() as db:
        tables(db)
        row = db.execute('SELECT host,name,path,expires,state,action_id FROM web_upload_slots WHERE id=?', (slot_id,)).fetchone()
    if not row:
        raise ValueError('Unknown upload slot')
    host, name, path, expires, state, action_id = row
    if state in ('open', 'receiving') and expires <= time.time():
        state = 'expired'
    return {'slot_id': slot_id, 'host': host, 'name': name, 'path': path, 'expires': expires,
            'state': state, 'action_id': action_id}


def is_slot(token):
    try:
        lookup(token)
        return True
    except ValueError:
        return False


def status(slot_id):
    s = lookup(slot_id)
    out = {'slot_id': slot_id, 'state': {'open': 'awaiting_upload'}.get(s['state'], s['state']),
           'host': s['host'], 'destination': s['path'] or '~/homelab-transfers/' + s['name'], 'expires': s['expires']}
    if s['action_id']:
        out['action_id'] = s['action_id']
    return out


def _claim(slot_id):
    with core.transaction() as db:
        tables(db)
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT host,name,path,expires,state FROM web_upload_slots WHERE id=?', (slot_id,)).fetchone()
        if not row or row[4] != 'open' or row[3] <= time.time():
            raise ValueError('Upload slot not open')
        db.execute("UPDATE web_upload_slots SET state='receiving' WHERE id=?", (slot_id,))
    return row


def _finish(slot_id, action_id):
    with core.transaction() as db:
        if action_id:
            db.execute("UPDATE web_upload_slots SET state='staged',action_id=? WHERE id=?", (action_id, slot_id))
        else:
            # A failed transfer reopens the slot until its original expiry; nothing was staged.
            db.execute("UPDATE web_upload_slots SET state='open' WHERE id=? AND state='receiving'", (slot_id,))


class _Body:
    """Synchronous reader over the async request stream for upload_store.stage."""

    def __init__(self, stream, length):
        self.stream = stream
        self.length = length
        self.buffer = b''
        self.done = False

    def getheader(self, name):
        return str(self.length) if name.lower() == 'content-length' else None

    async def _next(self):
        try:
            return await self.stream.__anext__()
        except StopAsyncIteration:
            return None

    def read(self, n):
        while len(self.buffer) < n and not self.done:
            chunk = anyio.from_thread.run(self._next)
            if chunk is None:
                self.done = True
            else:
                self.buffer += chunk
        out, self.buffer = self.buffer[:n], self.buffer[n:]
        return out


def csrf(secret, slot_id):
    return mr.csrf_for(secret, slot_id, 'web-upload')


def page_html(slot, secret, nonce):
    destination = slot['path'] or '~/homelab-transfers/' + slot['name']
    token = csrf(secret, slot['slot_id'])
    script = (
        "const f=document.getElementById('file'),b=document.getElementById('send'),s=document.getElementById('status');"
        "f.addEventListener('change',()=>{b.disabled=!f.files.length;});"
        "b.addEventListener('click',async()=>{if(!f.files.length)return;b.disabled=true;f.disabled=true;"
        "s.textContent='Bezig met uploaden…';"
        "try{const r=await fetch(location.pathname+'/file',{method:'PUT',credentials:'same-origin',"
        "headers:{'Content-Type':'application/octet-stream','X-Homelab-CSRF':" + repr(token) + "},body:f.files[0]});"
        "const j=await r.json().catch(()=>({}));"
        "if(r.ok&&j.review_url){s.textContent='Ontvangen. Je gaat naar de goedkeuring…';location.assign(j.review_url);}"
        "else{s.textContent=j.error||'Upload mislukt. Vernieuw de pagina en probeer opnieuw.';f.disabled=false;b.disabled=false;}}"
        "catch(e){s.textContent='Upload mislukt. Controleer de verbinding en probeer opnieuw.';f.disabled=false;b.disabled=false;}});")
    return ('<h1>Bestand uploaden</h1><p>Server: ' + mr.esc(slot['host']) + '</p><p>Doel: ' + mr.esc(destination) +
            '</p><p>Kies precies één bestand. Het wordt eerst privé op de MCP-server opgeslagen en gecontroleerd '
            '(grootte en SHA-256). Daarna volgt de gewone goedkeuring; zonder jouw akkoord wordt niets naar de '
            'server geschreven. Bestaande bestanden worden nooit overschreven.</p>'
            '<p><input type="file" id="file"></p><p><button class="primary" id="send" disabled>Uploaden</button></p>'
            '<p id="status" role="status"></p><script nonce="' + nonce + '">' + script + '</script>')


def headers_for(nonce):
    csp = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-" + nonce + "'; connect-src 'self'; "
           "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    return {**mr.HEADERS, 'Content-Security-Policy': csp}


def register(mcp):
    @mcp.custom_route(UPLOAD_PATH + '{slot_id}', methods=['GET'])
    async def upload_page(request):
        if (r := mr.gate()) is not None:
            return r
        slot_id = request.path_params['slot_id']
        if not mr.ID.fullmatch(slot_id):
            return mr.page('<h1>Ongeldig verzoek</h1>', 404)
        try:
            slot = lookup(slot_id)
        except ValueError:
            return mr.page('<h1>Upload niet beschikbaar</h1>', 404)
        s = mr.session(request.cookies.get(mr.COOKIE), slot_id)
        if not s:
            if slot['state'] != 'open':
                return mr.page('<h1>Upload niet meer beschikbaar</h1><p>Vraag in de chat een nieuwe uploadlink aan.</p>', 410)
            state, url = mr.begin_login(slot_id)
            r = mr.redirect(url)
            mr.cookie(r, mr.LOGIN_COOKIE, state, 300)
            return r
        if slot['state'] == 'staged' and slot['action_id']:
            return mr.page('<h1>Bestand ontvangen</h1><p>Actie-ID: ' + mr.esc(slot['action_id']) +
                           '</p><p>Open de goedkeuring via de chat.</p>')
        if slot['state'] != 'open':
            return mr.page('<h1>Upload niet meer beschikbaar</h1><p>Vraag in de chat een nieuwe uploadlink aan.</p>', 410)
        nonce = secrets.token_urlsafe(18)
        response = mr.page(page_html(slot, s[0], nonce))
        response.headers['Content-Security-Policy'] = headers_for(nonce)['Content-Security-Policy']
        return response

    @mcp.custom_route(UPLOAD_PATH + '{slot_id}/file', methods=['PUT'])
    async def upload_file(request):
        if (r := mr.gate()) is not None:
            return r
        def fail(message, code=400):
            return JSONResponse({'error': message}, status_code=code, headers=mr.HEADERS)
        slot_id = request.path_params['slot_id']
        if not mr.ID.fullmatch(slot_id):
            return fail('Ongeldig verzoek', 404)
        # Same-origin fetch with session cookie, header CSRF and a raw byte body only.
        if request.headers.get('origin') != mr.origin():
            return fail('Geen toegang', 403)
        if request.headers.get('content-type', '').split(';')[0].strip() != 'application/octet-stream':
            return fail('Ongeldig type', 415)
        sid = request.cookies.get(mr.COOKIE)
        s = mr.session(sid, slot_id)
        token = request.headers.get('x-homelab-csrf', '')
        if not s or not hmac.compare_digest(csrf(s[0], slot_id), token):
            return fail('Geen toegang of sessie verlopen', 403)
        length = request.headers.get('content-length')
        if not length or not length.isdigit() or int(length) <= 0:
            return fail('Lengte ontbreekt', 411)
        try:
            host, name, path, _, _ = _claim(slot_id)
        except ValueError:
            return fail('Upload niet meer beschikbaar', 410)
        action_id = None
        try:
            body = _Body(request.stream().__aiter__(), int(length))
            prepared = await anyio.to_thread.run_sync(file_ops.prepare_staged_upload, host, name, path, body)
            action_id = prepared['id']
        except ValueError as e:
            return fail(str(e) or 'Upload mislukt')
        except Exception:
            return fail('Upload mislukt')
        finally:
            _finish(slot_id, action_id)
        # Hand the authenticated owner straight to the review of the new exact action.
        new_sid, ttl = mr.create_session(s[1], action_id)
        response = JSONResponse({'action_id': action_id, 'review_url': mr.review_url(action_id)}, headers=mr.HEADERS)
        mr.cookie(response, mr.COOKIE, new_sid, ttl)
        return response
