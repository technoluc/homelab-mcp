"""Offline Chromium test: compact approval card layout in both host bridges.

Usage: python tests/browser_approval_compact.py [approval.html]
Requires Playwright and installed Chromium (CHROMIUM_PATH overrides default).
Synthetic actions only; no backend, credentials, approvals or network.

Checks for ssh_exec and typed cards, on a phone (390 px) and a wide chat (760 px):
- decision buttons appear within a compact height (simple card <= 360 px to the buttons);
- safety warnings stay visible outside the collapsed details;
- the complete script text is present before approval (compact preview, not truncated);
- details (facts, hashes, timeouts) are collapsed by default; no horizontal overflow.
The MCP Apps path (Claude) uses a sandboxed iframe host with ui/initialize and
tools/call; the legacy path (ChatGPT) uses window.openai.
"""
import json, os, pathlib, sys
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'approval.html'
HTML = SOURCE.read_text(encoding='utf-8').replace('__HOMELAB_WIDGET_BUILD__', 'compact-test')
SHA = 'a' * 64
# The SDK build (native_approval.html) only speaks MCP Apps; the source widget speaks both.
LEGACY = 'window.openai.callTool' in HTML
NONCE = 'n' * 43


def basis(signals, ai, conflicts=()):
    return {'schema': 1, 'facts': {'source': 'backend', 'host': 'node-a', 'privilege': {'label': 'Gewone SSH-gebruiker', 'elevated': False},
            'script_sha256': SHA, 'script_bytes': 30, 'operational_impact': 'niet_vastgesteld', 'signals': list(signals)},
            'approval': {'required': True, 'basis': 'free_shell', 'reason': 'Vrije shellopdracht: de backend stelt de werkelijke impact niet vast.'},
            'ai_expectation': ai, 'conflicts': list(conflicts)}


LONG = '\n'.join(f'echo "stap {i}" && ls -la /srv/app/data/{i}' for i in range(60)) + '\necho EINDE-VAN-SCRIPT'
CASES = {
    'touch': ({'id': 'a1', 'host': 'node-a', 'action': 'shell', 'risk': 'high / arbitrary shell', 'title': 'Shell-opdracht',
               'script': 'touch /tmp/homelab-mcp-test', 'elevated': False, 'timeout': 60,
               'review_basis': basis(['schrijven'], {'purpose': 'Testbestand aanmaken in /tmp.', 'expected_impact': 'routine_write', 'reversibility': 'reversible', 'source': 'ai', 'verified': False})},
              360, ['Bevat mogelijk: schrijven', 'niet geverifieerd', 'Testbestand aanmaken']),
    'conflict': ({'id': 'a2', 'host': 'paas-2', 'action': 'shell', 'risk': 'high / arbitrary shell', 'script': 'rm -rf /srv/data/old', 'elevated': True, 'timeout': 120,
                  'review_basis': basis(['verwijderen'], {'purpose': 'Alleen kijken.', 'expected_impact': 'read_only', 'source': 'ai', 'verified': False},
                                        ['AI verwacht alleen-lezen, maar de opdracht bevat signalen voor: verwijderen'])},
                 420, ['Tegenstrijdig: AI verwacht alleen-lezen', 'Bevat mogelijk: verwijderen', 'sudo/root']),
    'long': ({'id': 'a3', 'host': 'node-a', 'action': 'shell', 'risk': 'high / arbitrary shell', 'script': LONG, 'elevated': True, 'timeout': 600, 'review_basis': basis([], None)},
             420, ['61 regels']),
    'restart': ({'id': 'a4', 'host': 'node-a', 'action': 'restart', 'risk': 'disruptive', 'container': 'audiobookshelf', 'impact': 'Herstart audiobookshelf.'},
                330, ['kort onbereikbaar']),
    'proxmox_stop': ({'id': 'a5', 'host': 'hv-4', 'action': 'proxmox_power', 'operation': 'stop', 'risk': 'hoog / Proxmox-gast hard stoppen', 'title': 'Proxmox-gast hard stoppen · lab (307)',
                      'script': 'Node hv-4 · VMID 307 · stop', 'target': {'name': 'lab', 'vmid': 307, 'state': 'running'}},
                     360, ['Niet-opgeslagen gegevens kunnen verloren gaan']),
    'container_remove': ({'id': 'a6', 'host': 'node-a', 'action': 'container_remove', 'risk': 'change', 'script': 'docker rm old',
                          'target': {'name': 'old', 'state': 'exited', 'image': 'nginx:1.25'}}, 360, ['Niet terug te draaien']),
}

LEGACY_INIT = '''a=>{window.openai={toolOutput:a,toolResponseMetadata:{approval_nonce:'%s'},
callTool:async()=>({structuredContent:{id:a.id,state:'pending',expires:Date.now()/1000+600}})};}''' % NONCE

HOST = '''<!doctype html><body style="margin:0"><iframe id="w" sandbox="allow-scripts" style="width:100%%;height:2000px;border:0"></iframe><script>
const action=ACTION;window.messages=[];
window.addEventListener('message',e=>{const f=document.getElementById('w').contentWindow;if(e.source!==f)return;const m=e.data;if(m?.jsonrpc!=='2.0')return;messages.push(m.method);
const reply=r=>f.postMessage({jsonrpc:'2.0',id:m.id,result:r},'*');
if(m.method==='ui/initialize')reply({protocolVersion:m.params.protocolVersion,hostInfo:{name:'Fixture',version:'1'},hostCapabilities:{serverTools:{}},hostContext:{theme:'light'}});
else if(m.method==='ui/notifications/initialized')f.postMessage({jsonrpc:'2.0',method:'ui/notifications/tool-result',params:{content:[],structuredContent:action,_meta:{approval_nonce:'%s'}}},'*');
else if(m.method==='tools/call'&&m.params.name==='job_progress')reply({content:[],structuredContent:{id:action.id,state:'pending',expires:Date.now()/1000+600}});
else if(m.method==='tools/call')throw Error('unexpected tool '+m.params.name);});
document.getElementById('w').srcdoc=HTMLDOC;</script>''' % NONCE

MEASURE = '''()=>{const d=document,a=d.getElementById('approve'),main=d.querySelector('main');
const top=main.getBoundingClientRect().top;
const visibleText=n=>n&&!n.closest('details:not([open])')&&n.offsetParent!==null;
return {approve:!a.hidden&&!a.disabled,toButtons:Math.ceil(a.getBoundingClientRect().bottom-top),card:Math.ceil(main.getBoundingClientRect().height),
overflow:d.documentElement.scrollWidth>d.documentElement.clientWidth,
moreOpen:d.getElementById('more').open,factsVisible:visibleText(d.getElementById('reviewFacts')),
script:d.getElementById('command').textContent,text:main.innerText,
warningsVisible:d.getElementById('reviewWarnings').hidden?null:visibleText(d.getElementById('reviewWarnings'))};}'''


def serve(url, body):
    # Serve one synthetic page; every other request is blocked (no network).
    return lambda route: route.fulfill(body=body, content_type='text/html') if route.request.url == url else route.abort()


def check(name, action, limit, expected, m, width):
    where = f'{name}@{width}'
    assert m['approve'], where + ': approve not enabled'
    assert m['toButtons'] <= limit, f'{where}: buttons at {m["toButtons"]}px > {limit}px'
    assert not m['overflow'], where + ': horizontal overflow'
    assert m['moreOpen'] is False and not m['factsVisible'], where + ': details open by default'
    assert m['warningsVisible'] in (None, True), where + ': warnings hidden'
    if action['action'] == 'shell':
        assert m['script'] == action['script'], where + ': script text not complete'
    for text in expected:
        assert text in m['text'], f'{where}: missing {text!r}'
    assert SHA not in m['text'], where + ': hash visible by default'


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH') or None, headless=True, args=['--no-sandbox', '--disable-dev-shm-usage'])
    results = {}
    for width in (390, 760):
        for name, (action, limit, expected) in CASES.items():
            # Legacy ChatGPT bridge.
            if LEGACY:
                page = browser.new_page(viewport={'width': width, 'height': 2000})
                page.route('**/*', serve('https://widget.test/', HTML))
                page.add_init_script(script=f'({LEGACY_INIT})({json.dumps(action)})')
                page.goto('https://widget.test/')
                page.wait_for_function("()=>!document.getElementById('approve').hidden", timeout=5000)
                m = page.evaluate(MEASURE)
                check(name, action, limit, expected, m, width)
                results[f'legacy {name}@{width}'] = (m['toButtons'], m['card'])
                page.close()
            # MCP Apps bridge (Claude), sandboxed iframe with an opaque origin.
            page = browser.new_page(viewport={'width': width, 'height': 2000})
            host = HOST.replace('ACTION', json.dumps(action)).replace('HTMLDOC', json.dumps(HTML).replace('</', '<\\/'))
            page.route('**/*', serve('https://host.test/', host))
            page.goto('https://host.test/')
            frame = page.frame_locator('#w')
            frame.locator('#approve:not([hidden])').wait_for(timeout=5000)
            m = page.frames[1].evaluate(MEASURE)
            check(name, action, limit, expected, m, width)
            assert 'ui/initialize' in page.evaluate('messages'), name + ': no native handshake'
            results[f'mcp-apps {name}@{width}'] = (m['toButtons'], m['card'])
            if os.environ.get('SCREENSHOT_DIR'):
                page.frames[1].locator('main').screenshot(path=f"{os.environ['SCREENSHOT_DIR']}/{name}-{width}.png")
            page.close()
    browser.close()
for key, (to_buttons, card) in results.items():
    print(f'{key}: buttons at {to_buttons}px, card {card}px')
print('compact approval layout: OK')
