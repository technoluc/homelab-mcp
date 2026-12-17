"""Offline browser regression of the actual review presentation functions.

No controller bootstrap, SDK, approval, shell execution, server or network.
Run with installed Chromium/Playwright: python experiments/script_review_preview.py
"""
import ast
import html
import re
import shutil
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import shell_transport


def sources():
    source = (ROOT / 'approval.html').read_text()
    start = '// Presentation only: keep the original action and raw script untouched.'
    end = 'function show(a,n){'
    assert source.count(start) == source.count(end) == 1
    code = source[source.index(start):source.index(end)]
    # Use the actual DOM and stylesheet, only the presentation functions and
    # their existing listeners. Host resizing is deliberately stubbed.
    detail = re.search(r'<details id="commandDetails".*?</details>', source, re.S)[0]
    style = re.search(r'<style>.*?</style>', source, re.S)[0]
    markup = '<!doctype html><html lang="nl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'+style+'<body data-review-v2><main>'+detail+'</main></body></html>'
    tree = ast.parse((ROOT / 'mobile_review.py').read_text())
    names = {'esc', 'safe_text', 'shell_scope_html'}
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in names]
    assert {n.name for n in nodes} == names
    scope = {'html': html, 're': re, 'shell_transport': shell_transport}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), 'web-presentation-only', 'exec'), scope)
    return markup, code, scope['shell_scope_html'], scope['safe_text']


def inspect(page, web, fixture, view, safe):
    raw, spans = shell_transport.review_pages(fixture)
    payload = {'action': 'shell', 'script': fixture, 'script_bytes': len(raw)}
    page.evaluate('value => fixtureView.showCommand(value)', payload)
    assert page.locator('#commandDetails').evaluate('(e)=>e.open')
    js = page.evaluate('s=>fixtureView.scriptPages(s)', fixture)
    assert js['total'] == len(raw)
    assert [(p['from'], p['to']) for p in js['pages']] == spans
    chunks = []
    for i, (start, end) in enumerate(spans):
        part = raw[start:end].decode()
        shown = page.locator('#command').text_content()
        assert shown == html.unescape(safe(part))
        chunks.append(shown)
        status = page.locator('#scriptPageInfo').text_content()
        assert f'bytes {start+1}–{end} van {len(raw)}' in status
        assert 'Dit is niet het volledige script' in status
        assert page.locator('#scriptPrevious').is_disabled() == (i == 0)
        assert page.locator('#scriptNext').is_disabled() == (i == len(spans)-1)
        web.set_content(view(payload, str(i+1)))
        assert web.locator('pre code').text_content() == shown
        assert web.locator('p').first.text_content() == status
        assert web.get_by_role('link', name='‹ Vorige').count() == int(i > 0)
        assert web.get_by_role('link', name='Volgende ›').count() == int(i+1 < len(spans))
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        if i+1 < len(spans):
            link = web.get_by_role('link', name='Volgende ›')
            assert link.get_attribute('href') == f'?script_page={i+2}'
            # Intercept native link activation locally; no HTTP route exists.
            web.evaluate("document.addEventListener('click',e=>{e.preventDefault();window.fixtureLink=e.target.getAttribute('href')},{once:true})")
            link.focus()
            web.keyboard.press('Enter')
            assert web.evaluate('window.fixtureLink') == f'?script_page={i+2}'
            page.locator('#scriptNext').focus()
            page.keyboard.press('Enter')
    assert web.get_by_role('link', name='‹ Vorige').get_attribute('href') == f'?script_page={len(spans)-1}'
    page.locator('#scriptPrevious').focus()
    page.keyboard.press('Space')
    assert page.locator('#scriptPageInfo').text_content().startswith(f'Scriptdeel {len(spans)-1} /')
    page.locator('#scriptFull').focus()
    page.keyboard.press('Enter')
    full = page.locator('#command').text_content()
    assert full == ''.join(chunks) == html.unescape(safe(fixture))
    assert page.locator('#scriptPageInfo').text_content() == f'Volledig ontvangen script · {len(raw)} bytes.'
    assert page.locator('#scriptPrevious').is_disabled() and page.locator('#scriptNext').is_disabled()
    web.set_content(view(payload, 'all'))
    assert web.locator('pre code').text_content() == full
    assert web.locator('p').first.text_content() == page.locator('#scriptPageInfo').text_content()
    assert page.locator('#command *').count() == web.locator('pre code *').count() == 0
    page.keyboard.press('Space')
    assert page.locator('#scriptPageInfo').text_content().startswith(f'Scriptdeel {len(spans)-1} /')
    # Replace the observation while the detail remains open, including a
    # replacement while full view is active; old page and full mode must reset.
    page.keyboard.press('Enter')
    replacement = 'NIEUWE TEKST 🌿\n' * 400
    new_raw, new_spans = shell_transport.review_pages(replacement)
    page.evaluate('value=>fixtureView.showCommand(value)', {'action':'shell','script':replacement,'script_bytes':len(new_raw)})
    assert page.locator('#commandDetails').evaluate('(e)=>e.open')
    assert page.locator('#command').text_content() == html.unescape(safe(new_raw[:new_spans[0][1]].decode()))
    assert page.locator('#scriptPageInfo').text_content().startswith('Scriptdeel 1 /')
    assert page.locator('#scriptPrevious').is_disabled()
    for value, expected in [({'script':'ONVOLLEDIG','script_bytes':999},'ONVOLLEDIG'), ({},'Script ontbreekt')]:
        page.evaluate('value=>fixtureView.showCommand(value)', {'action':'shell',**value})
        assert page.locator('#command').text_content() == expected
        assert page.locator('#commandSummary').text_content() == 'Onbevestigde scriptinhoud'
        assert 'niet bevestigd' in page.locator('#scriptPageInfo').text_content()
        assert page.locator('#scriptPageNav').is_hidden()
        page.evaluate("document.getElementById('scriptFull').click();document.getElementById('scriptNext').click()")
        assert page.locator('#command').text_content() == expected
    for bad in ({'script':'ONVOLLEDIG','script_bytes':999}, {'script':''}):
        try:
            view(bad)
        except ValueError:
            pass
        else:
            raise AssertionError('Incomplete web review labelled complete')
    short = 'NIEUW KORT é\n'
    page.evaluate('value=>fixtureView.showCommand(value)', {'action':'shell','script':short,'script_bytes':len(short.encode())})
    assert page.locator('#command').text_content() == short
    assert page.locator('#scriptPageNav').is_hidden()
    assert page.locator('#scriptPageInfo').text_content().startswith('Volledig ontvangen script')


def main():
    executable = shutil.which('chromium') or shutil.which('chromium-browser')
    if not executable:
        raise SystemExit('Existing local Chromium required; no installation attempted')
    markup, code, view, safe = sources()
    # Inert text only. Cross a CRLF and four-byte Unicode boundary; include
    # combining marks, literal markup and control-character display escapes.
    fixture = 'A'*4095+'\r\n'+('é🌿 e\u0301 <voorbeeld>&\t\u202e\n'+'Z'*4095+'🚀\n')*3+'einde  \n'
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=executable, headless=True)
        try:
            for width in (320,390,900):
                for theme in ('light','dark'):
                    context = browser.new_context(offline=True, viewport={'width':width,'height':800}, color_scheme=theme)
                    requests, errors = [], []
                    context.route('**/*', lambda route: route.abort())
                    page, web = context.new_page(), context.new_page()
                    for tab in (page, web):
                        tab.on('request', lambda request: requests.append(request.url) if request.url.startswith(('http:','https:')) else None)
                        tab.on('pageerror', lambda error: errors.append(str(error)))
                    page.set_content(markup)
                    page.add_script_tag(content='const el=id=>document.getElementById(id);const resize=()=>{};\n'+code+'\nwindow.fixtureView={showCommand,scriptPages};')
                    inspect(page, web, fixture, view, safe)
                    assert not requests and not errors, (requests, errors)
                    assert page.locator('button').count() == 3 and page.locator('form').count() == 0
                    context.close()
                    print(f'{width}px {theme}: exact page/full parity, keyboard, replacement and incomplete input OK')
        finally:
            browser.close()


if __name__ == '__main__':
    main()
