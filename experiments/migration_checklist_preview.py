"""Networkless Chromium preview of the migration presentation model only.

Run with existing Playwright and local Chromium: python experiments/migration_checklist_preview.py.
No SDK, build, server, credentials, real records or action callbacks. This is
not a test of the actual React/SDK widget or its host keyboard behavior.
"""
import base64
from pathlib import Path
import shutil

from playwright.sync_api import sync_playwright

MODEL = Path(__file__).resolve().parents[1] / 'frontend/sdk-probe/native-center/model.mjs'
HTML = '''<!doctype html><html lang="nl"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Synthetische migratiepreview</title><style>
:root{color-scheme:light dark}body{font:14px system-ui;margin:0;padding:12px;background:Canvas;color:CanvasText}
main{max-width:680px;margin:auto}h1{font-size:18px}select{font:inherit;min-height:44px;max-width:100%}dl{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.4fr);gap:8px 10px;overflow-wrap:anywhere}dt,dd{margin:0}dd p{font-size:12px;margin:4px 0 8px}select:focus-visible{outline:2px solid currentColor;outline-offset:2px}
</style><main><h1>Migratie- en rollbackchecklist</h1><p>Lokale synthetische preview; geen SDK-widget of uitvoeringsbevoegdheid.</p>
<label for="scenario">Testscenario</label> <select id="scenario">
<option value="observed">Waargenomen</option><option value="partial">Onvolledig</option><option value="missing">Ontbrekend</option><option value="stale">Verouderd</option><option value="conflict">Tegenstrijdig</option><option value="claim">Onbevestigde claim</option></select>
<p id="status" role="status" aria-live="polite"></p><dl id="checks"></dl><p>Geen gereedmelding, uitvoeringsplan of toestemming.</p></main></html>'''
SCRIPT = r'''async url => {
  const {migrationChecklist}=await import(url);
  const id='a'.repeat(64),node='host:fixture<demo>';
  const snapshot={status:'ok',snapshot_id:id,stale:false,collection_status:'ok',rows:[{id:node}]};
  const detail={kind:'migration_evidence',status:'ok',id:node,snapshot_id:id,collection_status:'ok',rows:[{relationship:'direct_dependency',id:'volume:fixture'}],dependency_count:1,potential_impact_count:0,dependency_offset:0,impact_offset:0,dependency_has_more:false,impact_has_more:false,has_more:false,backup_verified:null,restore_verified:null,capacity_verified:null,downtime_verified:null,rollback_verified:null};
  const variants={observed:detail,partial:{...detail,collection_status:'partial'},missing:{...detail,status:'unavailable'},stale:{...detail,status:'snapshot_stale'},conflict:{...detail,dependency_count:2},claim:{...detail,rollback_verified:true}};
  const names={observed:'Waargenomen',partial:'Onvolledig',missing:'Open / onbekend',stale:'Verouderd',conflict:'Tegenstrijdig'};
  const choice=document.getElementById('scenario'),status=document.getElementById('status'),checks=document.getElementById('checks');
  const render=()=>{
    const view=migrationChecklist(variants[choice.value],snapshot);
    status.dataset.state=view.status;status.textContent=view.note;
    checks.replaceChildren();
    for(const c of view.checks){
      const dt=document.createElement('dt'),dd=document.createElement('dd'),strong=document.createElement('strong'),p=document.createElement('p');
      dt.textContent=c.label;dd.dataset.key=c.key;dd.dataset.state=c.state;strong.textContent=names[c.state];p.textContent=c.note;
      dd.append(strong,p);checks.append(dt,dd);
    }
  };
  choice.addEventListener('change',render);render();
}'''


def main():
    executable = shutil.which('chromium') or shutil.which('chromium-browser')
    if not executable:
        raise SystemExit('Existing local Chromium required; no installation attempted')
    module_url = 'data:text/javascript;base64,' + base64.b64encode(MODEL.read_bytes()).decode('ascii')
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=executable, headless=True)
        try:
            for width in (320,390,900):
                for theme in ('light','dark'):
                    context = browser.new_context(offline=True, viewport={'width':width,'height':800}, color_scheme=theme)
                    requests, errors = [], []
                    context.route('**/*', lambda route: route.abort())
                    page=context.new_page()
                    page.on('request', lambda request: requests.append(request.url) if request.url.startswith(('http:','https:')) else None)
                    page.on('pageerror', lambda error: errors.append(str(error)))
                    page.set_content(HTML)
                    page.evaluate(SCRIPT,module_url)
                    for scenario, state in [('observed','observed'),('partial','partial'),('missing','missing'),('stale','stale'),('conflict','conflict'),('claim','conflict')]:
                        page.select_option('#scenario',scenario)
                        assert page.get_attribute('#status','data-state')==state
                        assert page.locator('#checks dt').count()==12
                        assert page.get_attribute('[data-key="rollback"]','data-state')==('conflict' if scenario=='claim' else 'missing')
                        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                    page.select_option('#scenario','observed')
                    assert '<demo>' in page.locator('[data-key="source"]').inner_text()
                    assert page.locator('demo').count()==0
                    # Native keyboard controls in this standalone fixture only.
                    page.locator('#scenario').focus()
                    page.keyboard.press('ArrowDown')
                    assert page.input_value('#scenario')=='partial'
                    assert page.get_attribute('#status','data-state')=='partial'
                    assert page.locator('button, a, form').count()==0
                    assert not requests and not errors,(requests,errors)
                    context.close()
                    print(f'{width}px {theme}: six evidence scenarios + keyboard OK')
        finally:
            browser.close()


if __name__ == '__main__':
    main()
