"""Offline Chromium integration tests for exported widget candidates.
Usage: python tests/browser_native_candidates.py /path/to/candidates
Requires Playwright and installed Chromium (CHROMIUM_PATH overrides default).
All messages use synthetic fixtures; no real backend or user credentials.
"""
import json, pathlib, os, re, sys, hashlib
from playwright.sync_api import sync_playwright
DIR=pathlib.Path(sys.argv[1])
manifest=json.loads((DIR/'candidate-manifest.json').read_text())
assert set(manifest)=={'approval','dashboard','center'}
assert (DIR/'THIRD_PARTY_NOTICES.txt').stat().st_size>0
assert hashlib.sha256((DIR/'THIRD_PARTY_NOTICES.txt').read_bytes()).hexdigest()==(DIR/'THIRD_PARTY_NOTICES.sha256').read_text().strip()
for kind in manifest:
    assert 'id="homelab-third-party-notices"' not in (DIR/f'native_{kind}.html').read_text()
for kind,entry in manifest.items():
    data=(DIR/f'native_{kind}.html').read_bytes()
    assert len(data)==entry['bytes'] and hashlib.sha256(data).hexdigest()==entry['sha256']
# All requests intercepted; no real endpoints or credentials.
HOST_JS='''<iframe id="widget" sandbox="allow-scripts" style="width:100%;height:100vh;border:0" ></iframe><script>
window.messages=[];window.writes=[];window.mode=MODE;window.state='pending';window.id='fixture-action';window.nonce='x'.repeat(43);window.fixture={id,host:'preview-fixture',action:'shell',script:'echo FIXTURE',elevated:false,risk:'high / arbitrary shell',state:'pending'};
if(mode.startsWith('intent'))fixture={...fixture,script:'rm -rf /srv/fixture-data',elevated:true,review_basis:{schema:1,facts:{source:'backend',host:'preview-fixture',privilege:{label:'sudo/root',elevated:true},script_sha256:'b'.repeat(64),script_bytes:23,operational_impact:'niet_vastgesteld',signals:['verwijderen']},approval:{required:true,basis:'free_shell',reason:'Vrije shellopdracht: de backend stelt de werkelijke impact niet vast. Elke vrije opdracht vereist jouw persoonlijke goedkeuring, ook bij een lage AI-inschatting.'},ai_expectation:{purpose:'Synthetische testmap opruimen zonder echte data.',scope:'preview-fixture, alleen /srv/fixture-data',data:'Synthetische fixturebestanden',writes:'Verwijdert de testmap',external_destination:'geen',side_effects:'Geen services betrokken',expected_impact:'read_only',reversibility:'irreversible',risk_reason:'Fixture; bewust tegenstrijdig met de opdracht.',source:'ai',verified:false},conflicts:['AI verwacht alleen-lezen, maar de opdracht bevat signalen voor: verwijderen']}};
window.notify=(method,params)=>document.querySelector('iframe').contentWindow.postMessage({jsonrpc:'2.0',method,params},'*');
window.result=(x,meta)=>notify('ui/notifications/tool-result',{content:[],structuredContent:x,...(meta?{_meta:meta}:{})});
window.exportStatus={id,host:'preview-fixture',action:'file_download',dashboard_only:true,state:'succeeded',stage:'completed',expires:Math.floor(Date.now()/1000)+600,result:{exit_code:0,output:'DOWNLOAD_READY: report.txt',name:'report.txt',size:1536,sha256:'c'.repeat(64),resource_expires:Math.floor(Date.now()/1000)+900}};
if(mode==='export-interrupted')exportStatus={id,host:'preview-fixture',action:'file_download',dashboard_only:true,state:'failed_or_unknown',stage:'failed_or_unknown',expires:Math.floor(Date.now()/1000)+600,details:{last_stage:'running',native_export_progress:{phase:'receiving',received_bytes:12582912,total_bytes:33554432}},result:{exit_code:124,output:'Native export timed out; no resource published.',outcome:'export_incomplete'}};
window.cupRows=[{host:'preview-fixture',image:'fixture/app:1.2.0',type:'version',status:'update_available',in_use:true,current_version:'1.2.0',new_version:'1.3.0',new_tag:null,version_update_type:'minor',remote_digest:null,local_digests:null},{host:'preview-fixture',image:'fixture/worker:latest',type:'digest',status:'update_available',in_use:false,current_version:null,new_version:null,new_tag:null,version_update_type:null,remote_digest:'sha256:'+'2'.repeat(64),local_digests:['sha256:'+'1'.repeat(64)]}];
window.summary={schema:1,section:'summary',offset:0,status:'ok',snapshot_id:'a'.repeat(64),stale:false,cup:{stale:true,age_seconds:86400,scan_mode:'stored'},counts:{hosts:1,containers:0,services:2,warnings:0,cup_rows:0},collection_status:'partial',age_seconds:5,preview:true};
window.addEventListener('message',e=>{if(e.source!==document.querySelector('iframe').contentWindow||e.origin!=='null')return;let m=e.data;if(m.jsonrpc!=='2.0')return;messages.push(m);let reply=(r)=>e.source.postMessage({jsonrpc:'2.0',id:m.id,result:r},'*');let error=()=>e.source.postMessage({jsonrpc:'2.0',id:m.id,error:{code:-32603,message:'fixture failure'}},'*');
if(m.method==='ui/initialize'){reply({protocolVersion:m.params.protocolVersion,hostInfo:{name:'Fixture host',version:'1.0'},hostCapabilities:{serverTools:{},message:{text:{}}},hostContext:{theme:['keyboard','center-dark','center-cup-dark','intent-keyboard'].includes(mode)?'dark':'light',displayMode:'inline',availableDisplayModes:['inline']}});}
else if(m.method==='ui/notifications/initialized'){if(['center','center-dark','center-changed'].includes(mode)||mode.startsWith('center-cup'))result(summary);else if(mode.startsWith('export'))result(exportStatus);else if(mode==='dashboard')result({...fixture,dashboard_only:true,state:'succeeded',result:{exit_code:0,output:'FIXTURE COMPLETE'}});else if(['missing','late'].includes(mode))result(fixture);else if(mode==='badnonce')result(fixture,{approval_nonce:'!'.repeat(43)});else result(fixture,{approval_nonce:nonce});}
else if(m.method==='tools/call') {let n=m.params.name,a=m.params.arguments;
if(n==='job_progress'&&mode.startsWith('export')){reply({content:[],structuredContent:exportStatus});}
else if(n==='job_progress'){reply({content:[],structuredContent:{id:mode==='wrongid'?'other':id,state:mode==='dashboard'?'succeeded':mode==='expired'?'expired':state,expires:Math.floor(Date.now()/1000)+600,stage:'completed',...(mode==='dashboard'?{result:{exit_code:0,output:'FIXTURE COMPLETE'}}:{})}});}
else if(n==='approval_decide'){writes.push(a);if(mode==='uncertain'){error();return;}if(mode==='incomplete'){reply({resultType:'input_required',content:[],structuredContent:{id,state:'queued'}});return;}state=a.decision==='approve'?'queued':'rejected';reply({content:[],structuredContent:{id,state}});}
else if(n==='homelab_center_page'&&mode.startsWith('center-cup')&&a.section==='cup_updates'){const stale=mode==='center-cup-stale';reply({content:[],structuredContent:{...summary,section:a.section,offset:a.offset,cup:stale?summary.cup:{stale:false,age_seconds:120,scan_mode:'stored',last_updated:'2026-12-15T10:00:00Z',status:'ok'},rows:cupRows.map(r=>({...r,historical_only:stale,status:stale?'unknown':r.status})),total:cupRows.length,has_more:false}});}
else if(n==='homelab_center_page'){if(mode==='center-changed'&&a.section==='hosts'&&a.snapshot_id!==null){reply({content:[],structuredContent:{schema:1,section:a.section,offset:a.offset,status:'snapshot_changed'}});return;}reply({content:[],structuredContent:{...summary,section:a.section,offset:a.offset,rows:[{host:'preview-fixture',id:'host:preview-fixture'}],total:1,has_more:false}});}
else if(n==='homelab_host_health'){reply({content:[],structuredContent:{schema:1,host:a.host,status:'ok',observed_at:123,metrics:{cpu_usage_pct:12}}});}
else {error();}}
else if(m.id!==undefined)reply({});});</script>'''
ROW_LABEL='Open preview-fixture — Docker: onbekend · Mounts: onbekend'
# Use sandboxed srcdoc, with the listener installed before loading the actual bundle.
# Out-of-process sandboxed iframes (Chromium IsolateSandboxedIframes) close the
# Playwright target on srcdoc assignment; the sandbox attribute itself still applies.
with sync_playwright() as pw:
 browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH') or ('/usr/bin/chromium' if pathlib.Path('/usr/bin/chromium').is_file() else None),headless=True,args=['--no-sandbox','--disable-dev-shm-usage','--disable-features=IsolateSandboxedIframes'])
 def run(mode,width):
  context=browser.new_context(viewport={'width':width,'height':1000},color_scheme='dark' if mode in ('keyboard','center-dark','center-cup-dark','intent-keyboard') else 'light');page=context.new_page();errors=[];external=[];page.on('pageerror',lambda e:errors.append(str(e)))
  kind='center' if mode.startswith('center') else 'dashboard' if mode in ('dashboard','export','export-interrupted') else 'approval'
  page.route('**/*',lambda r:(external.append(r.request.url),r.abort()));page.set_content(HOST_JS.replace('MODE',json.dumps(mode)));page.locator('#widget').evaluate('(el,html)=>el.srcdoc=html',(DIR/f'native_{kind}.html').read_text());f=page.frame_locator('#widget');page.wait_for_function("messages.some(m=>m.method==='ui/notifications/initialized')",timeout=7000)
  if mode in ('center','center-dark'):
   f.locator('.snapshot-line').get_by_text('Vaste testfixture',exact=True).wait_for(timeout=5000)
   assert f.locator('.metric').filter(has_text='Containers').locator('strong').inner_text()=='—'
   assert f.locator('.metric').filter(has_text='Services').locator('strong').inner_text()=='2'
   assert not f.locator('footer').is_visible()
   # Nav controls deliberately use ordinary HTML buttons to avoid the SDK
   # Button background utility overriding foreground/background contrast.
   assert f.locator('nav[aria-label="Onderdelen"] .nav-control').count()>0
   contrasts=f.locator('nav .nav-control:not(:disabled)').evaluate_all("""els=>els.map(e=>{
      // Canvas parses computed CSS colors including color(srgb ...) from color-mix.
      const ctx=document.createElement('canvas').getContext('2d',{willReadFrequently:true});
      function rgb(s){ctx.clearRect(0,0,1,1);ctx.fillStyle='#ff00ff';ctx.fillStyle=s;ctx.fillRect(0,0,1,1);const [r,g,b,a]=ctx.getImageData(0,0,1,1).data;return [r,g,b,a/255]}
      function composite(top,bottom){return bottom.slice(0,3).map((v,i)=>v*(1-top[3])+top[i]*top[3])}
      let bg=matchMedia('(prefers-color-scheme: dark)').matches?[0,0,0]:[255,255,255];
      const chain=[];for(let n=e;n;n=n.parentElement)chain.unshift(n);
      for(const n of chain)bg=composite(rgb(getComputedStyle(n).backgroundColor),bg);
      const fg=composite(rgb(getComputedStyle(e).color),bg);
      const lum=c=>c.slice(0,3).map(v=>{v/=255;return v<=.04045?v/12.92:((v+.055)/1.055)**2.4}).reduce((a,v,i)=>a+v*[.2126,.7152,.0722][i],0);
      const a=lum(fg),b=lum(bg);return (Math.max(a,b)+.05)/(Math.min(a,b)+.05)
   })""")
   assert min(contrasts)>=4.5,contrasts
   f.get_by_role('button',name='Infra',exact=True).click(timeout=5000)
   f.get_by_role('button',name=re.compile(r'^Open preview-fixture( — |$)')).click(timeout=5000)
   assert not f.locator('.compact-row').is_visible()
   f.get_by_role('button',name='Meet CPU, RAM en opslag').click(timeout=5000)
   f.get_by_text('Hostdiagnose: preview-fixture').wait_for(timeout=5000)
   assert f.get_by_role('meter',name='CPU gebruikt').get_attribute('value')=='12'
   assert f.locator('.host-meter').filter(has_text='RAM').locator('strong').inner_text()=='—'
   assert f.locator('nav[aria-label="Onderdelen"]').is_visible()
   f.get_by_role('button',name='‹ Terug naar Hosts',exact=True).click(timeout=5000)
   assert f.get_by_role('button',name=re.compile(r'^Open preview-fixture( — |$)')).is_visible()
   assert not f.get_by_text('Hostdiagnose: preview-fixture').is_visible()
   assert page.evaluate('messages.filter(m=>m.method==="tools/call").map(m=>m.params.name)')==['homelab_center_page','homelab_host_health']
  elif mode.startswith('center-cup'):
   stale=mode=='center-cup-stale'
   f.locator('.snapshot-line').get_by_text('Vaste testfixture',exact=True).wait_for(timeout=5000)
   f.get_by_role('button',name='Services',exact=True).click(timeout=5000)
   f.get_by_role('button',name='CUP-updates',exact=True).click(timeout=5000)
   row=f.get_by_role('button',name=re.compile(r'^Open fixture\/app:1\.2\.0 — '))
   row.wait_for(timeout=5000)
   assert ('Historische CUP-observatie' if stale else 'CUP meldt update') in row.get_attribute('aria-label'),row.get_attribute('aria-label')
   assert f.get_by_role('group',name='CUP-versievergelijking').count()==0 and f.locator('.cup-detail').count()==0
   if mode=='center-cup-dark':row.focus();row.press('Enter')
   else:row.click(timeout=5000)
   detail=f.locator('section[aria-label="CUP-versievergelijking"]');detail.wait_for(timeout=5000)
   heading=f.locator('.selected-row h2');assert heading.evaluate('(e)=>e===document.activeElement'),'detail heading must receive focus'
   text=detail.inner_text()
   if stale:
    assert 'Historische CUP-observatie — geen actuele updatestatus' in text and 'laatst gemeld' in text and 'Niet actueel' in text,text
    assert 'CUP meldt een nieuwere versie' not in text,text
   else:
    assert 'CUP meldt een nieuwere versie' in text and 'door CUP gemeld' in text and '2 min oud' in text,text
   for needle in ('1.2.0','1.3.0','Minor-versie (CUP)','Volgens CUP in gebruik door een container','2026-12-15T10:00:00Z' if not stale else 'stored'):
    assert needle in text,(needle,text)
   assert text.count('Niet in CUP-bewijs')==2 and 'Architectuur' in text and 'Release notes' in text,text
   for bad in ('gezond','up-to-date','Actueel bijgewerkt'):assert bad not in text.split('Alleen opgeslagen')[0],(bad,text)
   contrasts=detail.locator('.cup-value,.facts dt,.facts dd,.metric-label,.snapshot-status').evaluate_all("""els=>els.map(e=>{
      const ctx=document.createElement('canvas').getContext('2d',{willReadFrequently:true});
      function rgb(s){ctx.clearRect(0,0,1,1);ctx.fillStyle='#ff00ff';ctx.fillStyle=s;ctx.fillRect(0,0,1,1);const [r,g,b,a]=ctx.getImageData(0,0,1,1).data;return [r,g,b,a/255]}
      function composite(top,bottom){return bottom.slice(0,3).map((v,i)=>v*(1-top[3])+top[i]*top[3])}
      let bg=matchMedia('(prefers-color-scheme: dark)').matches?[0,0,0]:[255,255,255];
      const chain=[];for(let n=e;n;n=n.parentElement)chain.unshift(n);
      let opacity=1;for(const n of chain){bg=composite(rgb(getComputedStyle(n).backgroundColor),bg);opacity*=Number(getComputedStyle(n).opacity)}
      const c=rgb(getComputedStyle(e).color);const fg=composite([c[0],c[1],c[2],c[3]*opacity],bg);
      const lum=c=>c.slice(0,3).map(v=>{v/=255;return v<=.04045?v/12.92:((v+.055)/1.055)**2.4}).reduce((a,v,i)=>a+v*[.2126,.7152,.0722][i],0);
      const x=lum(fg),y=lum(bg);return (Math.max(x,y)+.05)/(Math.min(x,y)+.05)})""")
   assert min(contrasts)>=4.5,contrasts
   f.get_by_role('button',name='‹ Terug naar CUP-updates',exact=True).click(timeout=5000)
   f.get_by_role('button',name=re.compile(r'^Open fixture\/worker:latest — ')).click(timeout=5000)
   detail.wait_for(timeout=5000);text=detail.inner_text()
   assert 'sha256:'+'1'*64 in text and 'sha256:'+'2'*64 in text,text
   assert ('Registry-digest niet lokaal gemeld' in text) and ('Volgens CUP niet in gebruik' in text),text
   assert 'Soort update' not in text,text
   made=page.evaluate("messages.filter(m=>m.method==='tools/call').map(m=>[m.params.name,m.params.arguments.section])")
   assert all(n=='homelab_center_page' for n,_ in made) and ['homelab_center_page','cup_updates'] in made,made
  elif mode=='center-changed':
   f.locator('.snapshot-line').get_by_text('Vaste testfixture',exact=True).wait_for(timeout=5000)
   f.get_by_role('button',name='Infra',exact=True).click(timeout=5000)
   f.get_by_text('Momentopname gewijzigd. Laad het overzicht opnieuw.').wait_for(timeout=5000)
   # Nothing from the earlier snapshot is presented as current.
   assert f.locator('.compact-row').count()==0 and f.locator('.metric').count()==0 and f.locator('.snapshot-line').count()==0
   group=f.get_by_role('group',name='Herstel van momentopname');assert group.is_visible()
   assert 'niets opnieuw verzameld of uitgevoerd' in group.inner_text()
   recover=group.get_by_role('button',name='Herlaad opgeslagen overzicht',exact=True);assert recover.is_enabled()
   calls="messages.filter(m=>m.method==='tools/call').map(m=>[m.params.name,m.params.arguments])"
   recover.evaluate('(b)=>b.click()');page.wait_for_timeout(150);assert len(page.evaluate(calls))==1
   recover.click(timeout=5000)
   f.locator('.metric').filter(has_text='Services').locator('strong').filter(has_text='2').wait_for(timeout=5000)
   assert f.get_by_role('group',name='Herstel van momentopname').count()==0
   made=page.evaluate(calls)
   assert [n for n,_ in made]==['homelab_center_page','homelab_center_page'],made
   assert made[0][1]['section']=='hosts' and made[0][1]['snapshot_id']=='a'*64,made
   assert made[1][1]=={'section':'summary','offset':0,'snapshot_id':None},made
  elif mode=='export':
   f.locator('#message').filter(has_text='Export klaar in tijdelijke privéopslag').wait_for(timeout=5000)
   text=f.locator('#message').inner_text()
   assert text.startswith('Uitvoering geslaagd · Export klaar'),text
   assert '1.536 bytes · ontvangst door de client niet bevestigd' in text,text
   assert 'verlopen' not in text,text
   assert f.locator('#logs').inner_text()=='DOWNLOAD_READY: report.txt'
   assert not f.locator('#approve').is_visible() and page.evaluate('writes.length')==0
  elif mode=='export-interrupted':
   f.locator('#message').filter(has_text='Export onderbroken').wait_for(timeout=5000)
   text=f.locator('#message').inner_text()
   assert text.startswith('Mislukt of resultaat onzeker · Export onderbroken na 12.582.912 / 33.554.432 bytes van de bron gelezen (laatste waarneming, niet geverifieerd)'),text
   assert 'gecontroleerde hervatpositie: geen' in text and 'hervatten niet mogelijk; een nieuwe export vereist een nieuwe goedkeuring' in text,text
   assert 'Export klaar' not in text and 'Ontvangen' not in text,text
   assert not f.locator('#approve').is_visible() and page.evaluate('writes.length')==0
   names=set(page.evaluate("messages.filter(m=>m.method==='tools/call').map(m=>m.params.name)"));assert names<={'job_progress'},names
  elif mode=='dashboard':
   f.locator('#message').filter(has_text='Uitvoering geslaagd').wait_for(timeout=5000);assert not f.locator('#approve').is_visible();assert not f.locator('#reject').is_visible();assert f.locator('#logs').inner_text()=='FIXTURE COMPLETE'
  elif mode in ('approve','reject','uncertain','cancel','keyboard','late','incomplete','intent','intent-keyboard'):
   if mode.startswith('intent'):
    f.locator('#approve').wait_for(timeout=5000)
    # Compact card: warnings, unverified AI goal and decision visible; details folded.
    assert f.locator('#reviewWarnings').is_visible() and f.locator('#reviewAiSection').is_visible()
    assert not f.locator('#reviewFacts').is_visible() and not f.locator('#reviewWhy').is_visible()
    assert 'sudo/root' in f.locator('#host').inner_text()
    f.locator('#more > summary').click()
    assert 'persoonlijke goedkeuring' in f.locator('#reviewWhy').inner_text()
    facts=f.locator('#reviewFacts').inner_text()
    assert 'Niet vastgesteld (vrije opdracht)' in facts,facts
    assert f.locator('#reviewSignals').inner_text().strip().endswith('Bevat mogelijk: verwijderen')
    assert f.locator('#reviewAiSection .review-source').inner_text()=='AI · niet geverifieerd'
    assert 'Tegenstrijdig: AI verwacht alleen-lezen' in f.locator('#reviewConflicts').inner_text()
    assert 'Hoog' in f.locator('#risk').inner_text()
    assert f.locator('#command').inner_text()=='rm -rf /srv/fixture-data'
    for sel in ('#reviewWhy','#reviewAi','#reviewConflicts','#reviewFacts'):
     box=f.locator(sel).evaluate('(e)=>({r:e.getBoundingClientRect().right,w:document.documentElement.clientWidth})');assert box['r']<=box['w']+1,(sel,box)
    if mode=='intent-keyboard':
     summary=f.locator('#commandSummary');summary.focus();assert summary.evaluate('(e)=>e===document.activeElement')
     was=f.locator('#commandDetails').evaluate('(e)=>e.open');summary.press('Enter');assert f.locator('#commandDetails').evaluate('(e)=>e.open')!=was
     summary.press('Enter');assert f.locator('#commandDetails').evaluate('(e)=>e.open')==was
   if mode=='late':
    page.wait_for_function("messages.some(m=>m.method==='tools/call'&&m.params.name==='job_progress')",timeout=5000)
    assert not f.locator('#approve').is_visible()
    page.evaluate("result({...fixture,id:'other'},{approval_nonce:nonce})");page.wait_for_timeout(150);assert not f.locator('#approve').is_visible()
    page.evaluate("result(fixture,{approval_nonce:nonce})")
   button=f.locator('#reject' if mode=='reject' else '#approve');button.wait_for(timeout=5000);assert button.is_enabled();assert button.get_attribute('aria-disabled') is None;assert button.get_attribute('tabindex') is None
   # untrusted click is ignored
   button.evaluate('(b)=>b.click()');page.wait_for_timeout(100);assert page.evaluate('writes.length')==0
   if mode=='cancel':
    page.evaluate("notify('ui/notifications/tool-cancelled',{reason:'fixture cancellation'})");page.wait_for_timeout(150);assert not button.is_visible();assert page.evaluate('writes.length')==0
   else:
    # The optional chat report lives in the folded details and is off by default.
    assert f.locator('#follow').evaluate('(e)=>e.checked')==False
    if mode in ('keyboard','intent-keyboard'):
     assert f.locator('html').get_attribute('data-review-theme')=='dark'
     button.focus();button.press('Enter')
    else:button.click(timeout=5000)
    page.wait_for_function('writes.length===1',timeout=5000);page.wait_for_timeout(300)
    assert page.evaluate('writes[0]')=={'action_id':'fixture-action','approval_token':'x'*43,'decision':'reject' if mode=='reject' else 'approve','auto_report':False}
    assert not button.is_visible();button.evaluate('(b)=>b.click()');page.wait_for_timeout(150);assert page.evaluate('writes.length')==1
    if mode in ('uncertain','incomplete'):assert 'niet bevestigd' in f.locator('#message').inner_text()
  else:
   page.wait_for_function("messages.some(m=>m.method==='tools/call'&&m.params.name==='job_progress')",timeout=5000);page.wait_for_timeout(250);assert not f.locator('#approve').is_visible();assert not f.locator('#reject').is_visible();assert page.evaluate('writes.length')==0
  assert not errors,errors
  assert not external,external
  # width sanity for actual content
  dims=f.locator('html').evaluate('(e)=>({scroll:e.scrollWidth,client:e.clientWidth})');assert dims['scroll']<=dims['client']+2,dims
  print('PASS',mode,width,flush=True);context.close()
 for w in [320,390,768,900,1440]:
  for mode in ['approve','reject','dashboard','center']:run(mode,w)
 run('center-dark',390)
 run('center-changed',320);run('center-changed',390)
 run('export',320);run('export',390)
 run('export-interrupted',320);run('export-interrupted',390)
 for mode in ['center-cup','center-cup-stale']:run(mode,320);run(mode,390)
 run('center-cup-dark',390)

 run('intent',320);run('intent',390);run('intent-keyboard',390)
 for mode in ['missing','badnonce','wrongid','expired','uncertain','cancel','keyboard','late','incomplete']:run(mode,390)
 browser.close()
