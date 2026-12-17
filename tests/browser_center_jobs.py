"""Offline Chromium test: readable task rows in the exported Control Center.
Usage: python tests/browser_center_jobs.py /path/to/candidates
Requires Playwright and installed Chromium (CHROMIUM_PATH overrides default).
Synthetic ledger rows only; no real backend, credentials or network.
"""
import hashlib, json, os, pathlib, sys
from playwright.sync_api import sync_playwright

DIR = pathlib.Path(sys.argv[1])
entry = json.loads((DIR / 'candidate-manifest.json').read_text())['center']
HTML = (DIR / 'native_center.html').read_bytes()
assert len(HTML) == entry['bytes'] and hashlib.sha256(HTML).hexdigest() == entry['sha256']
ID_A, ID_B, ID_C, ID_D = 'A' * 32, 'B_b-' * 8, 'C' * 32, 'D' * 32
ROWS = [
    {'id': ID_A, 'host': 'node-a', 'action': 'routine_volume_backup', 'expires': 1, 'state': 'failed_or_unknown', 'approved_at': None, 'queue_expires': None, 'queue_age_seconds': None, 'start_in_seconds': None, 'report_state': 'accepted_unconfirmed'},
    {'id': ID_B, 'host': 'preview-fixture-with-a-deliberately-long-server-name', 'action': 'shell', 'expires': 1, 'state': 'pending'},
    {'id': ID_C, 'host': 'pve', 'action': 'proxmox_vm_create', 'expires': 1, 'state': 'queued', 'approved_at': 100, 'queue_expires': 700, 'queue_age_seconds': 120, 'start_in_seconds': 480, 'report_state': 'not_requested'},
    {'id': ID_D, 'host': 'h', 'action': 'file_download', 'expires': 1, 'state': 'queued', 'approved_at': None, 'queue_expires': None, 'queue_age_seconds': None, 'start_in_seconds': None, 'report_state': 'not_requested'},
]
HOST_JS = '''<iframe id="widget" sandbox="allow-scripts" style="width:100%;height:100vh;border:0"></iframe><script>
window.messages=[];window.rows=ROWS;
window.summary={schema:1,section:'summary',offset:0,status:'ok',snapshot_id:'a'.repeat(64),stale:false,cup:{stale:true,age_seconds:86400,scan_mode:'stored'},counts:{hosts:1,containers:0,services:0,warnings:0,cup_rows:0},collection_status:'partial',age_seconds:5};
const notify=(method,params)=>document.querySelector('iframe').contentWindow.postMessage({jsonrpc:'2.0',method,params},'*');
window.addEventListener('message',e=>{if(e.source!==document.querySelector('iframe').contentWindow||e.origin!=='null')return;const m=e.data;if(m.jsonrpc!=='2.0')return;messages.push(m);
const reply=r=>e.source.postMessage({jsonrpc:'2.0',id:m.id,result:r},'*');
if(m.method==='ui/initialize')reply({protocolVersion:m.params.protocolVersion,hostInfo:{name:'Fixture host',version:'1.0'},hostCapabilities:{serverTools:{},message:{text:{}}},hostContext:{theme:'light',displayMode:'inline',availableDisplayModes:['inline']}});
else if(m.method==='ui/notifications/initialized')notify('ui/notifications/tool-result',{content:[],structuredContent:summary});
else if(m.method==='tools/call'&&m.params.name==='homelab_specialist_page'&&m.params.arguments.section==='jobs')reply({content:[],structuredContent:{schema:1,section:'jobs',filter:m.params.arguments.job_filter??'all',offset:0,status:'ok',coverage:'live_ledger_not_immutable_snapshot',observed_at:123,scheduler:{coverage:'ledger_and_config_not_worker_liveness',worker_capacity:2,active_count:0,queued_count:1,pending_count:1},total:rows.length,has_more:false,rows}});
else if(m.id!==undefined)e.source.postMessage({jsonrpc:'2.0',id:m.id,error:{code:-32603,message:'fixture failure'}},'*');});</script>'''.replace('ROWS', json.dumps(ROWS))
LABELS = [
    'Open Routine: volumeback-up — Mislukt of resultaat onzeker · Chatmelding door client aangenomen, ontvangst niet bevestigd · Server: node-a · ID AAAAAAAA',
    'Open Shell-opdracht — Wacht op jouw goedkeuring · Server: preview-fixture-with-a-deliberately-long-server-name · ID B_b-B_b-',
    'Open Ubuntu-VM aanmaken — Goedgekeurd · wacht op uitvoering · Goedgekeurd 2 min geleden, start uiterlijk binnen 8 min (bij waarneming) · Server: pve · ID CCCCCCCC',
    'Open Bestand exporteren — Goedgekeurd · wacht op uitvoering · Wachttijd onbekend · Server: h · ID DDDDDDDD',
]

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH') or None, headless=True, args=['--no-sandbox', '--disable-dev-shm-usage'])

    def run(width):
        context = browser.new_context(viewport={'width': width, 'height': 900})
        page = context.new_page(); errors = []; external = []
        page.on('pageerror', lambda e: errors.append(str(e)))
        page.route('**/*', lambda r: (external.append(r.request.url), r.abort()))
        page.set_content(HOST_JS)
        page.locator('#widget').evaluate('(el,html)=>el.srcdoc=html', HTML.decode())
        f = page.frame_locator('#widget')
        page.wait_for_function("messages.some(m=>m.method==='ui/notifications/initialized')", timeout=7000)
        f.get_by_role('button', name='Taken', exact=True).click(timeout=5000)
        for label in LABELS:
            f.get_by_role('button', name=label, exact=True).wait_for(timeout=5000)
        rows = f.locator('.compact-row')
        assert rows.count() == 4
        text = rows.all_inner_texts()
        # Raw ledger identifiers are no longer the visible row title.
        assert not any(t.startswith(('routine_volume_backup', 'shell', 'failed_or_unknown')) for t in text), text
        assert 'geslaagd' not in text[0], text
        # Narrow screens: rows wrap, never overflow horizontally.
        for box in rows.evaluate_all('els=>els.map(e=>({scroll:e.scrollWidth,client:e.clientWidth}))'):
            assert box['scroll'] <= box['client'] + 2, (width, box)
        dims = f.locator('html').evaluate('e=>({scroll:e.scrollWidth,client:e.clientWidth})')
        assert dims['scroll'] <= dims['client'] + 2, (width, dims)
        # Detail keeps the readable heading and the raw technical fields.
        f.get_by_role('button', name=LABELS[0], exact=True).click(timeout=5000)
        assert f.get_by_role('heading', name='Routine: volumeback-up', exact=True).is_visible()
        f.locator('details summary').filter(has_text='Technische details').click(timeout=5000)
        facts = f.locator('.selected-row dl.facts').inner_text()
        assert 'routine_volume_backup' in facts and 'failed_or_unknown' in facts and ID_A in facts, facts
        calls = page.evaluate('messages.filter(m=>m.method==="tools/call").map(m=>m.params.name)')
        assert calls == ['homelab_specialist_page'], calls
        # No timer or polling: nothing is fetched without a trusted click.
        page.wait_for_timeout(2500)
        assert page.evaluate('messages.filter(m=>m.method==="tools/call").length') == 1
        assert not errors, errors
        assert not external, external
        print('PASS jobs-readable', width, flush=True)
        context.close()

    for w in (320, 390, 768, 1440):
        run(w)
    browser.close()
