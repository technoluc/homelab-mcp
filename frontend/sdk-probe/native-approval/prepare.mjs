// Build-time adapter; reuse original review state machine and ledger callbacks.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';
const here=fileURLToPath(new URL('.',import.meta.url));
const original=readFileSync(resolve(here,'../../../approval.html'),'utf8');
const one=(source,old,replacement)=>{
  assert.equal(source.split(old).length,2,'Source anchor changed: '+old.slice(0,100));
  return source.replace(old,()=>replacement);
};
const between=(source,start,end,replacement)=>{
  assert.equal(source.split(start).length,2,'Start anchor changed: '+start);
  assert.equal(source.split(end).length,2,'End anchor changed: '+end);
  const a=source.indexOf(start),b=source.indexOf(end);
  assert.ok(a<b,'Anchor order changed');
  return source.slice(0,a)+replacement+source.slice(b);
};
export function adapt(html,dashboard=false){
  const match=html.match(/<script>\n([\s\S]*?)\n<\/script>/g);
  assert.equal(match?.length,1,'Expected single original controller');
  let script=match[0].slice(9,-10);
  script=one(script,"const DASHBOARD_ONLY=false;",'const DASHBOARD_ONLY='+dashboard+';');
  script=between(script,'function notify(method,params={})','function acceptResult(r){',
    "const sdk=new App({name:'Homelab review',version:'0.1.0'},{availableDisplayModes:['inline']},{autoResize:true,strict:true,allowUnsafeEval:false,webMcpBridge:false});\n"+
    "let sdkClosed=false;\n"+
    "async function rpc(method,params){\n"+
    "  if(sdkClosed || nativeInitState!=='ready')throw Error('SDK bridge unavailable');\n"+
    "  const options={timeout:15000,maxTotalTimeout:15000,resetTimeoutOnProgress:false,allowInputRequired:true};\n"+
    "  let result;\n"+
    "  if(method==='tools/call')result=await sdk.callServerTool(params,options);\n"+
    "  else if(method==='ui/message')result=await sdk.sendMessage(params,options);\n"+
    "  else if(method==='ui/update-model-context')result=await sdk.updateModelContext(params,options);\n"+
    "  else throw Error('Unsupported SDK method');\n"+
    "  if(sdkClosed)throw Error('SDK bridge closed');\n"+
    "  if(!result||typeof result!=='object'||Array.isArray(result)||(result.resultType!==undefined&&result.resultType!=='complete'))throw Error('Incomplete SDK result; no replay');\n"+
    "  return result;\n"+
    "}\n");
  script=between(script,"window.addEventListener('message',e=>","// Result delivery and message capability", '');
  script=between(script,'if(parent!==window){','function boundedLegacy(invoke){','');
  script=between(script,'function call(name,args){','function candidateKey(c){',
    "async function call(name,args){await nativeReady;return rpc('tools/call',{name,arguments:args});}\n"+
    "function resize(){} // SDK autoResize owns sizing.\n"+
    "function sdkContext(){if(sdkClosed)return;const ctx=safeContext(sdk.getHostContext());if(ctx.theme){applyDocumentTheme(ctx.theme);reviewTheme(ctx.theme,true);}for(const [side,value] of Object.entries(ctx.safe))document.documentElement.style.setProperty('--safe-'+side,value+'px');}\n");
  script=one(script,"function visible(){return document.visibilityState!=='hidden';}","function visible(){return !sdkClosed && document.visibilityState!=='hidden';}");
  script=one(script,"function boundedLegacy(invoke){","function boundedLegacy(invoke){\n  if(sdkClosed)return Promise.reject(Error('SDK bridge closed'));");
  script=one(script,"window.addEventListener('openai:set_globals',load);","");
  script=one(script,"action=a; nonce=n;","action=a; nonce=typeof n==='string'&&/^[A-Za-z0-9_-]{43}$/.test(n)?n:null;");
  script=one(script,"typeof n!=='string'||n.length!==43","typeof n!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(n)");
  script=one(script,"function renderStatus(r){","function renderStatus(r){if(sdkClosed)return;");
  script=one(script,"function renderBridgeDiagnostics(){","function renderBridgeDiagnostics(){if(sdkClosed)return;");
  script=one(script,"async function sendReport(manual){","async function sendReport(manual){if(sdkClosed)return;");
  script=one(script,"async function sendSelection(e){","async function sendSelection(e){if(sdkClosed)return;");
  script=one(script,"Promise.resolve().then(invoke).then(","Promise.resolve().then(()=>{if(sdkClosed)throw Error('SDK bridge closed');return invoke();}).then(");
  script=one(script,"button.disabled=Boolean(unsavedObservation)||observationBusy;resize();","button.disabled=sdkClosed||Boolean(unsavedObservation)||observationBusy;resize();");
  script=between(script,'load();const timer=setInterval(', "setTimeout(()=>{clearInterval(timer);",
    "function stopSDK(){if(sdkClosed)return;sdkClosed=true;lifecycleEpoch++;clearTimeout(pollTimer);pendingVerified=false;nonce=null;hideReviewControls();el('refresh').disabled=true;el('batchPrepare').disabled=true;el('report').disabled=true;el('saveObservation').disabled=true;}\n"+
    "sdk.onteardown=()=>{stopSDK();return {};};sdk.onclose=stopSDK;sdk.onhostcontextchanged=sdkContext;\n"+
    "sdk.ontoolresult=r=>{if(!sdkClosed&&r&&!r.isError&&!r.is_error&&(r.resultType===undefined||r.resultType==='complete'))acceptResult(r);};\n"+
    "sdk.ontoolcancelled=()=>{stopSDK();el('message').textContent='Host heeft het oorspronkelijke toolverzoek onderbroken. Controleer de opgeslagen jobstatus; geen backend-annulering bevestigd.';};\n"+
    "nativeInitState='pending';nativeReady=Promise.resolve().then(async()=>{await sdk.connect(guardedTransport(JSONRPCMessageSchema),{timeout:8000,maxTotalTimeout:8000,resetTimeoutOnProgress:false,allowInputRequired:true});if(sdkClosed)return;acceptHostCapabilities({hostCapabilities:sdk.getHostCapabilities(),hostContext:sdk.getHostContext()});sdkContext();}).catch(()=>{nativeInitState='failed';nativeMessage=false;messageExtension=false;hideReviewControls();}).finally(renderBridgeDiagnostics);\n"+
    "window.addEventListener('pagehide',()=>{stopSDK();void sdk.close().catch(()=>{});},{once:true});\n");
  script=one(script,'setTimeout(()=>{clearInterval(timer);','setTimeout(()=>{if(sdkClosed)return;');
  assert.ok(!script.includes('parent.postMessage')&&!script.includes('window.openai.callTool'));
  // Keep mutable decision controls as real HTML buttons. React Button's
  // disabled prop also owns ARIA, tabindex and event handling, so mutating
  // only the DOM disabled property leaves a visually enabled but inert control.
  // The SDK App still owns the transport; the original controller owns every
  // decision, focus, visibility and disabled transition.
  // Compact card: the SDK badge sits on the host
  // line; the build fingerprint already lives in the folded details.
  html=one(html,'<div class="sub"><span id="host"></span></div>','<div class="sub"><span id="host"></span><span id="widgetMode"></span></div>');
  html=one(html,match[0],'<script type="module" src="./controller.js"></script>');
  const imports="import './sdk.css';\nimport React from 'react';\nimport {createRoot} from 'react-dom/client';\nimport {Badge} from '@openai/apps-sdk-ui/components/Badge';\nimport {App,applyDocumentTheme} from '@modelcontextprotocol/ext-apps';\nimport {safeContext} from '../../controller.mjs';\nimport {JSONRPCMessageSchema} from '@modelcontextprotocol/core';\nimport {guardedTransport} from '../../guarded-transport.mjs';\n";
  const bootstrap="createRoot(document.getElementById('widgetMode')).render(React.createElement(Badge,{color:'secondary'},'"+(dashboard?'Opgeslagen status':'Menselijke beoordeling')+"'));\n"+
    "for(const id of ['reject','approve','refresh']){const b=document.getElementById(id);if(!(b instanceof HTMLButtonElement)||!b.disabled||b.hasAttribute('aria-disabled')||b.hasAttribute('tabindex'))throw Error('Native decision control invalid');}\n";
  return {html,script:imports+bootstrap+script};
}
for(const dashboard of [false,true]){
  const dir=resolve(here,dashboard?'generated-dashboard':'generated-approval');
  mkdirSync(dir,{recursive:true});
  const result=adapt(original,dashboard);
  writeFileSync(resolve(dir,'index.html'),result.html);
  writeFileSync(resolve(dir,'controller.js'),result.script);
  writeFileSync(resolve(dir,'sdk.css'), '@import "tailwindcss" source(none);\n@source "./controller.js";\n@import "@openai/apps-sdk-ui/css";\n@source "../../node_modules/@openai/apps-sdk-ui";\nbody{padding:var(--safe-top,0px) var(--safe-right,0px) var(--safe-bottom,0px) var(--safe-left,0px)}\n'+"\n#widgetMode{font-size:11.5px;line-height:1}\n#widgetMode:empty{display:none}\n");
}
