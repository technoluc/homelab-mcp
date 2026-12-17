"""Offline negative SDK transport regression, not actual ChatGPT acceptance.

Usage: python browser_negative.py dist/index.html /usr/bin/chromium
"""
import hashlib
import sys
from pathlib import Path

from playwright.sync_api import expect, sync_playwright
from browser_smoke import CSP, HOST


SIBLING = r'''() => {
    const sibling = document.createElement('iframe');
    sibling.setAttribute('sandbox', 'allow-scripts');
    sibling.style.display = 'none';
    const forged = {jsonrpc:'2.0', id:pending, result:{content:[],
        structuredContent:{authenticated:true, service:'Homelab MCP'}}};
    sibling.srcdoc = '<script>parent.frames[0].postMessage(' + JSON.stringify(forged) +
        ',"*");parent.postMessage({proof:"sibling-sent"},"*");</script>';
    window.addEventListener('message', e => {
        if (e.source === sibling.contentWindow && e.data?.proof === 'sibling-sent') {
            window.siblingSent = true;
        }
    });
    document.body.appendChild(sibling);
}'''


def run(bundle, chromium):
    html = bundle.decode('utf-8').replace('<head>', '<head>' + CSP, 1)
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=chromium,
                                    args=['--no-sandbox', '--disable-background-networking'])
        for mode in ('sibling', 'init-timeout'):
            context = browser.new_context(viewport={'width': 390, 'height': 650}, has_touch=True)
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
                if mode == 'init-timeout':
                    page.evaluate('window.ignoreInit=true')
                page.evaluate("html=>document.querySelector('iframe').srcdoc=html", html)
                frame = page.frame_locator('iframe').first
                status = frame.get_by_role('status').first
                button = frame.get_by_role('button', name='Test verbinding')
                if mode == 'sibling':
                    expect(status).to_have_text('Hostbridge verbonden; callback nog niet getest.')
                    page.evaluate('hold=true')
                    button.tap()
                    expect(status).to_have_text('Read-only verbinding testen…')
                    expect(button).to_be_disabled()
                    page.wait_for_function('pending!==null')
                    page.evaluate(SIBLING)
                    page.wait_for_function('window.siblingSent===true')
                    page.wait_for_timeout(200)
                    expect(status).to_have_text('Read-only verbinding testen…')
                    expect(button).to_be_disabled()
                    assert page.evaluate("messages.filter(m=>m.method==='tools/call').length") == 1
                    page.evaluate("send({id:pending,result:{content:[],structuredContent:{authenticated:false,service:'Homelab MCP'}}})")
                    expect(status).to_have_text('Toolaanroep niet bevestigd.')
                    print('PASS sibling forged matching-id success ignored, legitimate negative result accepted; no replay')
                else:
                    expect(status).to_have_text('Hostverbinding gesloten.', timeout=12000)
                    expect(button).to_be_disabled()
                    button.evaluate('(b)=>b.click()')
                    page.wait_for_timeout(100)
                    assert page.evaluate("messages.filter(m=>m.method==='ui/initialize').length") == 1
                    assert page.evaluate("messages.filter(m=>m.method==='tools/call').length") == 0
                    print('PASS no host initialization response: closes, no callback or retry')
                assert not requests and not errors and not console_errors, (requests, errors, console_errors)
            finally:
                context.close()
        browser.close()


if __name__ == '__main__':
    data = Path(sys.argv[1]).read_bytes()
    print('Bundle SHA256:', hashlib.sha256(data).hexdigest())
    run(data, sys.argv[2])
