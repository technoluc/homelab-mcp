'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const script=fs.readFileSync('mobile_probe.html','utf8').split('<script>')[1].split('</script>')[0];
const flush=()=>new Promise(resolve=>setImmediate(resolve));
function setup(legacy=false){
  const events=new Map(),sent=[],timers=new Map(),values=new Map(),elements=new Map();let seq=0,legacyCalls=0;
  const style={setProperty:(k,v)=>values.set(k,v),removeProperty:k=>values.delete(k)};
  const document={documentElement:{style},getElementById(id){if(!elements.has(id))elements.set(id,{textContent:'',disabled:true,addEventListener(n,f){this[n]=f;}});return elements.get(id);}};
  const parent={postMessage:m=>sent.push(m)};
  const window={addEventListener:(n,f)=>events.set(n,f),removeEventListener:n=>events.delete(n)};
  if(legacy)window.openai={callTool:async()=>{legacyCalls++;return {authenticated:true,service:'Homelab MCP'};}};
  vm.runInNewContext(script,{document,parent,window,CSS:{supports:()=>true},setTimeout:f=>{timers.set(++seq,f);return seq;},clearTimeout:id=>timers.delete(id)});
  return {sent,style,values,el:id=>document.getElementById(id),legacyCalls:()=>legacyCalls,
    receive:(data,source=parent)=>events.get('message')?.({source,data:{jsonrpc:'2.0',...data}}),
    expire:()=>{for(const [id,f] of [...timers]){timers.delete(id);f();}},
    click:(trusted=true)=>document.getElementById('test').click({isTrusted:trusted})};
}
async function initialize(u,context={}){
  u.receive({id:u.sent[0].id,result:{protocolVersion:'2026-01-26',hostContext:context}});await flush();
}
test('native init, trusted read-only callback and no duplicate in-flight calls',async()=>{
  const u=setup(true);await initialize(u,{theme:'dark',safeAreaInsets:{bottom:25}});
  assert.equal(u.style.colorScheme,'dark');assert.equal(u.values.get('--safe-bottom'),'25px');
  assert.equal(u.sent[1].method,'ui/notifications/initialized');assert.equal(u.el('test').disabled,false);
  await u.click(false);assert.equal(u.sent.length,2);
  const a=u.click();await u.click();assert.equal(u.sent.length,3);assert.equal(u.sent[2].params.name,'auth_check');
  u.receive({id:u.sent[2].id,result:{structuredContent:{authenticated:true,service:'Homelab MCP'}}});await a;
  assert.match(u.el('status').textContent,/geslaagd/);assert.equal(u.legacyCalls(),0);
});
test('foreign messages ignored; timeout falls back only during initialization',async()=>{
  const u=setup(true);u.receive({id:1,result:{protocolVersion:'2026-01-26'}},{});await flush();assert.equal(u.el('test').disabled,true);
  u.expire();await flush();assert.match(u.el('diagnostic').textContent,/legacy/);await u.click();assert.equal(u.legacyCalls(),1);
  const v=setup(true);await initialize(v);const a=v.click();v.expire();await a;assert.equal(v.legacyCalls(),0);assert.match(v.el('diagnostic').textContent,/timeout/);
});
test('malformed callback is not success; unknown protocol fails closed',async()=>{
  const u=setup();await initialize(u);const a=u.click();u.receive({id:u.sent[2].id,result:{}});await a;assert.match(u.el('status').textContent,/niet bevestigd/);
  const v=setup();v.receive({id:1,result:{protocolVersion:'unknown'}});await flush();assert.equal(v.el('test').disabled,true);
});
test('host context is bounded and teardown clears pending work',async()=>{
  const u=setup();await initialize(u);
  u.receive({method:'ui/notifications/host-context-changed',params:{theme:'light',safeAreaInsets:{top:1000,left:-1},styles:{variables:{'--color-text-primary':'red','--color-border-primary':'url(https://example.invalid)','--unlisted':'x'}}}});
  assert.equal(u.style.colorScheme,'light');assert.equal(u.values.get('--safe-top'),'96px');assert.equal(u.values.get('--safe-left'),'0px');assert.equal(u.values.get('--color-text-primary'),'red');assert.equal(u.values.has('--color-border-primary'),false);assert.equal(u.values.has('--unlisted'),false);
  const a=u.click();u.receive({method:'ui/resource-teardown',id:99,params:{}});await a;
  assert.equal(u.el('test').disabled,true);assert.equal(u.sent.at(-1).id,99);const n=u.sent.length;await u.click();assert.equal(u.sent.length,n);
});
