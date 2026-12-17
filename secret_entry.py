"""Owner-only web entry of one Coolify application secret.

The model never sees or passes the value. An MCP tool reserves a slot for one
exact application and key; the owner signs in with the existing Authentik
web-review flow and types the value on that page. Submitting it on the
authenticated page is the owner's own act (no model involvement); the server
writes it once through the provisioning API and verifies it on the controller
by SHA-256, so the value is never placed in an SSH command, a tool result, the
database or a log. No redeploy: the running app uses it from its next
deployment (coolify_app_configure with redeploy=true, behind its own card).
"""
import hashlib
import hmac
import secrets
import time

from urllib.parse import parse_qs

import anyio

import core
import coolify_app_config as cac
import coolify_provision as provision
import mobile_review as mr

SLOT_SECONDS = 600
PATH = '/approvals/secret/'
MAX_VALUE = 4096


def tables(db):
    db.execute('CREATE TABLE IF NOT EXISTS web_secret_slots (id TEXT PRIMARY KEY, app_uuid TEXT NOT NULL, app_name TEXT NOT NULL, '
               'key TEXT NOT NULL, existed INTEGER NOT NULL, expires INTEGER NOT NULL, state TEXT NOT NULL, outcome TEXT, finished INTEGER)')


def slot_url(slot_id):
    if not mr.ID.fullmatch(slot_id):
        raise ValueError('Invalid secret slot')
    return mr.origin() + PATH + slot_id


def create(app_uuid, key):
    """Reserve one secret entry for an exact application and key. No write yet."""
    if not mr.enabled():
        raise ValueError('Secret entry requires WEB_APPROVALS_ENABLED=true (owner web page)')
    cac.check_key(key)
    if key in cac.SELF_PROTECTED:
        raise ValueError(key + ' is needed by this MCP server itself; change it in Coolify')
    s = cac.observe(app_uuid)
    rows = [e for e in s['env'] if e['key'] == key]
    if len(rows) > 1:
        raise ValueError('Key exists more than once; resolve it in Coolify first')
    slot_id = secrets.token_urlsafe(24)
    expires = int(time.time()) + SLOT_SECONDS
    with core.transaction() as db:
        tables(db)
        db.execute('DELETE FROM web_secret_slots WHERE expires<=?', (int(time.time()) - 7 * 86400,))
        db.execute('INSERT INTO web_secret_slots VALUES (?,?,?,?,?,?,?,NULL,NULL)',
                   (slot_id, app_uuid, str(s['name'])[:200], key, int(bool(rows)), expires, 'open'))
    return {'slot_id': slot_id, 'state': 'awaiting_value', 'application_uuid': app_uuid, 'application': s['name'],
            'key': key, 'key_exists': bool(rows), 'expires': expires, 'secret_url': slot_url(slot_id),
            'next_step': ('Show secret_url to the owner as a clickable link. The owner signs in with Authentik and types '
                          'the value there; never ask for the value in chat. Then call coolify_app_secret_status with '
                          'slot_id (timeout up to 50) until state is stored_verified or failed. No redeploy happens; '
                          'offer coolify_app_configure with redeploy=true (its own card) if the app must use it now.')}


def lookup(slot_id):
    if not isinstance(slot_id, str) or not mr.ID.fullmatch(slot_id):
        raise ValueError('Invalid secret slot')
    with core.transaction() as db:
        tables(db)
        row = db.execute('SELECT app_uuid,app_name,key,existed,expires,state,outcome,finished FROM web_secret_slots WHERE id=?',
                         (slot_id,)).fetchone()
    if not row:
        raise ValueError('Unknown secret slot')
    app_uuid, name, key, existed, expires, state, outcome, finished = row
    if state == 'open' and expires <= time.time():
        state = 'expired'
    return {'slot_id': slot_id, 'application_uuid': app_uuid, 'application': name, 'key': key,
            'key_existed': bool(existed), 'expires': expires, 'state': state, 'outcome': outcome, 'finished': finished}


def is_slot(token):
    try:
        lookup(token)
        return True
    except ValueError:
        return False


def status(slot_id):
    s = lookup(slot_id)
    out = {k: s[k] for k in ('slot_id', 'application_uuid', 'application', 'key', 'state', 'expires')}
    out['state'] = {'open': 'awaiting_value'}.get(out['state'], out['state'])
    if s['outcome']:
        out['outcome'] = s['outcome']
    if s['state'] == 'stored_verified':
        out['next_step'] = ('Stored and verified on the controller. Not deployed: the running app uses it from its next '
                            'deployment (coolify_app_configure redeploy=true behind a card).')
    return out


def _claim(slot_id):
    with core.transaction() as db:
        tables(db)
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT app_uuid,key,existed,expires,state FROM web_secret_slots WHERE id=?', (slot_id,)).fetchone()
        if not row or row[4] != 'open' or row[3] <= time.time():
            raise ValueError('Secret slot not open')
        db.execute("UPDATE web_secret_slots SET state='writing' WHERE id=?", (slot_id,))
    return row


def _finish(slot_id, state, outcome):
    with core.transaction() as db:
        db.execute('UPDATE web_secret_slots SET state=?,outcome=?,finished=? WHERE id=?', (state, outcome, int(time.time()), slot_id))


def valid_value(value):
    if not isinstance(value, str) or not 0 < len(value) <= MAX_VALUE:
        raise ValueError('Waarde ontbreekt of is te lang')
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('Gebruik één regel zonder stuurtekens')
    return value


def store(slot_id, value):
    """Write once and verify by hash. The value only lives in this call's memory."""
    app_uuid, key, existed, _, _ = _claim(slot_id)
    try:
        s = cac.observe(app_uuid)
        rows = [e for e in s['env'] if e['key'] == key]
        if len(rows) > 1 or bool(rows) != bool(existed):
            _finish(slot_id, 'failed', 'blocked_scope_changed')
            return 'blocked_scope_changed'
        item = {'key': key, 'value': value}
        if not rows:
            item.update(is_literal=True, is_preview=False)
        provision.request('PATCH', '/applications/' + app_uuid + '/envs/bulk', {'data': [item]})
        after = cac.observe(app_uuid, {key: {'sha256': hashlib.sha256(value.encode()).hexdigest()}})
        mine = [e for e in after['env'] if e['key'] == key]
        if len(mine) == 1 and mine[0].get('matches_requested') is True and after.get('other_digest') == s.get('other_digest'):
            _finish(slot_id, 'stored_verified', 'stored_verified')
            return 'stored_verified'
        _finish(slot_id, 'failed', 'stored_unverified')
        return 'stored_unverified'
    except provision.ApiError as e:
        outcome = 'write_refused_permission' if e.status in (401, 403) else 'write_refused'
        _finish(slot_id, 'failed', outcome)
        return outcome
    except Exception:
        _finish(slot_id, 'failed', 'outcome_unknown')
        return 'outcome_unknown'


def csrf(secret, slot_id):
    return mr.csrf_for(secret, slot_id, 'secret-entry')


OUTCOME_TEXT = {
    'stored_verified': 'Opgeslagen en op de Coolify-controller gecontroleerd. Er is niet gedeployed; de app gebruikt de waarde vanaf de volgende deployment.',
    'stored_unverified': 'Verstuurd, maar niet bevestigd. Controleer de sleutel in Coolify; niet automatisch opnieuw geprobeerd.',
    'blocked_scope_changed': 'De applicatie is gewijzigd sinds de link is gemaakt. Er is niets geschreven; vraag een nieuwe link aan.',
    'write_refused_permission': 'Coolify weigerde het schrijven: het API-token mist waarschijnlijk de write-rechten.',
    'write_refused': 'Coolify weigerde het schrijven. Er is niets bevestigd.',
    'outcome_unknown': 'Resultaat onbekend. Controleer de sleutel in Coolify; niet automatisch opnieuw geprobeerd.',
}


def form_html(slot, secret):
    verb = 'vervangen' if slot['key_existed'] else 'toevoegen'
    return ('<h1>Geheim ' + verb + '</h1><p>Applicatie: ' + mr.esc(slot['application']) + '</p><p>Sleutel: <b>' + mr.esc(slot['key']) +
            '</b></p><p>Typ of plak de waarde hieronder. Ze gaat rechtstreeks naar Coolify en wordt niet aan Claude of ChatGPT '
            'getoond, niet opgeslagen in de MCP-database en niet gelogd. Er volgt geen redeploy.</p>'
            '<form method="post" action="' + PATH + slot['slot_id'] + '/value" autocomplete="off">'
            '<input type="hidden" name="csrf" value="' + mr.esc(csrf(secret, slot['slot_id'])) + '">'
            '<p><input type="password" name="value" required maxlength="' + str(MAX_VALUE) + '" autocomplete="new-password" '
            'style="font:inherit;width:100%;min-height:44px" aria-label="Waarde"></p>'
            '<p><button class="primary" type="submit">Opslaan in Coolify</button></p></form>')


def register(mcp):
    @mcp.custom_route(PATH + '{slot_id}', methods=['GET'])
    async def secret_page(request):
        if (r := mr.gate()) is not None:
            return r
        slot_id = request.path_params['slot_id']
        if not mr.ID.fullmatch(slot_id):
            return mr.page('<h1>Ongeldig verzoek</h1>', 404)
        try:
            slot = lookup(slot_id)
        except ValueError:
            return mr.page('<h1>Link niet beschikbaar</h1>', 404)
        s = mr.session(request.cookies.get(mr.COOKIE), slot_id)
        if not s:
            if slot['state'] != 'open':
                return mr.page('<h1>Link niet meer beschikbaar</h1><p>Vraag in de chat een nieuwe link aan.</p>', 410)
            state, url = mr.begin_login(slot_id)
            r = mr.redirect(url)
            mr.cookie(r, mr.LOGIN_COOKIE, state, 300)
            return r
        if slot['outcome']:
            return mr.page('<h1>Klaar</h1><p>' + mr.esc(OUTCOME_TEXT.get(slot['outcome'], slot['outcome'])) + '</p>')
        if slot['state'] != 'open':
            return mr.page('<h1>Link niet meer beschikbaar</h1><p>Vraag in de chat een nieuwe link aan.</p>', 410)
        return mr.page(form_html(slot, s[0]), approval_form=True)

    @mcp.custom_route(PATH + '{slot_id}/value', methods=['POST'])
    async def secret_value(request):
        if (r := mr.gate()) is not None:
            return r
        slot_id = request.path_params['slot_id']
        if not mr.ID.fullmatch(slot_id):
            return mr.page('<h1>Ongeldig verzoek</h1>', 404)
        if request.headers.get('origin') != mr.origin():
            return mr.deny()
        if request.headers.get('content-type', '').split(';')[0].strip() != 'application/x-www-form-urlencoded':
            return mr.page('<h1>Ongeldig verzoek</h1>', 415)
        length = request.headers.get('content-length', '')
        if not length.isdigit() or int(length) > MAX_VALUE * 4 + 512:
            return mr.page('<h1>Te groot</h1>', 413)
        s = mr.session(request.cookies.get(mr.COOKIE), slot_id)
        raw = await request.body()
        try:
            form = parse_qs(raw.decode(), strict_parsing=True, keep_blank_values=True)
        except (UnicodeDecodeError, ValueError):
            return mr.deny()
        finally:
            raw = None
        if set(form) != {'csrf', 'value'} or any(len(v) != 1 for v in form.values()):
            return mr.deny()
        token = form['csrf'][0]
        if not s or not hmac.compare_digest(csrf(s[0], slot_id), token):
            return mr.deny()
        try:
            value = valid_value(form.pop('value')[0])
        except ValueError as e:
            return mr.page('<h1>Niet opgeslagen</h1><p>' + mr.esc(str(e)) + '</p>', 400)
        try:
            outcome = await anyio.to_thread.run_sync(store, slot_id, value)
        except ValueError:
            return mr.page('<h1>Link niet meer beschikbaar</h1><p>Vraag in de chat een nieuwe link aan.</p>', 410)
        finally:
            value = None
        ok = outcome == 'stored_verified'
        return mr.page('<h1>' + ('Opgeslagen' if ok else 'Niet bevestigd') + '</h1><p>' + mr.esc(OUTCOME_TEXT[outcome]) +
                       '</p><p>Je kunt terug naar de chat.</p>', 200 if ok else 502)
