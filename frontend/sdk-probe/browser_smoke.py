"""Offline Chromium smoke for the built SDK, not a real ChatGPT host test.

Usage: python browser_smoke.py dist/index.html /usr/bin/chromium
Requires Playwright (tested 1.57.0) and Chromium (tested 144.0.7559.96).
"""
import hashlib
import sys
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

HOST = '''<!doctype html><meta charset="utf-8"><style>body{margin:0}iframe{border:0;width:100%;height:500px}</style>
<script>
window.messages=[];window.hold=false;window.pending=null;
window.result={content:[],structuredContent:{authenticated:true,service:'Homelab MCP'}};
window.send=m=>document.querySelector('iframe').contentWindow.postMessage({jsonrpc:'2.0',...m},'*');
addEventListener('message',e=>{
  if(e.source!==document.querySelector('iframe').contentWindow)return;
  const m=e.data;messages.push(m);
  if(m.method==='ui/initialize'&&!window.ignoreInit)send({id:m.id,result:{protocolVersion:m.params.protocolVersion,hostInfo:{name:'mock-host',version:'1.0'},hostCapabilities:{serverTools:{}},hostContext:{theme:'dark',displayMode:'inline',availableDisplayModes:['inline','fullscreen'],safeAreaInsets:{top:10,left:12,right:12,bottom:9}}}});
  if(m.method==='tools/call'){if(hold)pending=m.id;else send({id:m.id,result});}
  if(m.method==='ui/request-display-mode')send({id:m.id,result:{mode:'fullscreen'}});
});
</script><iframe sandbox="allow-scripts"></iframe>'''
CSP = '''<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; font-src data:; base-uri 'none'; form-action 'none'">'''


def run(bundle, chromium):
    # The only injected markup is the test CSP; original JS and CSS are unchanged.
    html = bundle.decode('utf-8').replace('<head>', '<head>' + CSP, 1)
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=chromium, args=['--no-sandbox', '--disable-background-networking'])
        for width in (320, 900):
            context = browser.new_context(viewport={'width': width, 'height': 650}, has_touch=width == 320)
            requests, errors, console_errors = [], [], []
            def block(route):
                requests.append(route.request.url)
                route.abort()
            context.route('**/*', block)
            page = context.new_page()
            page.on('pageerror', lambda e: errors.append(str(e)))
            page.on('console', lambda m: console_errors.append(m.text) if m.type == 'error' else None)
            try:
                page.set_content(HOST)
                page.evaluate("html=>document.querySelector('iframe').srcdoc=html", html)
                frame = page.frame_locator('iframe')
                button = frame.get_by_role('button', name='Test verbinding')
                status = frame.get_by_role('status').first
                expect(status).to_have_text('Hostbridge verbonden; callback nog niet getest.', timeout=10000)
                assert page.evaluate("messages.filter(m=>m.method==='ui/initialize').length") == 1
                assert page.evaluate("messages.some(m=>m.method==='ui/notifications/initialized')")
                page.evaluate("send({method:'ui/notifications/tool-result',params:result})")
                expect(status).to_have_text('Hostbridge verbonden; callback nog niet getest.')
                button.evaluate('(b)=>b.click()')
                page.wait_for_timeout(100)
                assert not page.evaluate("messages.some(m=>m.method==='tools/call')")
                button.tap() if width == 320 else button.press('Enter')
                expect(status).to_have_text('MCP-authenticatie bevestigd.')
                assert page.evaluate("messages.filter(m=>m.method==='tools/call').map(m=>m.params.name)") == ['auth_check']
                assert frame.locator('html').get_attribute('data-theme') == 'dark'
                assert frame.locator('html').evaluate('(e)=>e.scrollWidth<=e.clientWidth')
                assert button.bounding_box()['height'] >= 44
                page.evaluate("send({method:'ui/notifications/host-context-changed',params:{theme:'light',safeAreaInsets:{top:1000,left:0,right:0,bottom:0}}})")
                expect(frame.locator('html')).to_have_attribute('data-theme', 'light')
                assert frame.locator('html').evaluate("e=>e.style.getPropertyValue('--safe-top')") == '96px'
                frame.get_by_role('button', name='Volledig scherm').click()
                expect(frame.get_by_text('Volledig scherm', exact=True)).to_have_count(1)
                assert page.evaluate("messages.filter(m=>m.method==='ui/request-display-mode').map(m=>m.params.mode)") == ['fullscreen']
                page.evaluate("result={content:[],structuredContent:{authenticated:false,service:'Homelab MCP'}}")
                button.click()
                expect(status).to_have_text('Toolaanroep niet bevestigd.')
                page.evaluate('hold=true')
                button.click()
                expect(button).to_be_disabled()
                expect(status).to_have_text('Read-only verbinding testen…')
                page.evaluate("send({method:'ui/resource-teardown',id:900,params:{}})")
                expect(status).to_have_text('Hostverbinding gesloten.')
                page.evaluate("send({id:pending,result:{content:[],structuredContent:{authenticated:true,service:'Homelab MCP'}}})")
                expect(status).to_have_text('Hostverbinding gesloten.')
                expect(button).to_be_disabled()
                assert page.evaluate("messages.filter(m=>m.method==='tools/call').length") == 3
                assert not requests and not errors and not console_errors, (requests, errors, console_errors)
                print(f'PASS {width}px: init, trusted input, read-only callback, context, mode, teardown, late result, CSP')
            finally:
                context.close()
        browser.close()


if __name__ == '__main__':
    data = Path(sys.argv[1]).read_bytes()
    print('Bundle SHA256:', hashlib.sha256(data).hexdigest())
    run(data, sys.argv[2])
