import {test} from 'node:test';
import assert from 'node:assert/strict';
import {guardedTransport} from './guarded-transport.mjs';
async function setup(){
  let listener,closed=0,errors=0;const received=[],sent=[];
  const peer={postMessage:(message,target)=>sent.push({message,target})};
  const self={parent:peer,addEventListener:(name,fn)=>{assert.equal(name,'message');listener=fn},removeEventListener:(name,fn)=>{assert.equal(name,'message');assert.equal(fn,listener);listener=null}};
  const schema={safeParse:raw=>raw.id===null?{success:false}:{success:true,data:raw}};
  const transport=guardedTransport(schema,self);
  transport.onmessage=m=>received.push(m);transport.onerror=()=>errors++;transport.onclose=()=>closed++;
  await transport.start();
  return {transport,peer,self,received,sent,counts:()=>({errors,closed}),deliver:(raw,source=peer)=>listener?.({source,data:raw})};
}
test('parent-only transport, normal result and exact outbound message',async()=>{
  const s=await setup(),raw={jsonrpc:'2.0',id:1,result:{content:[]}};
  s.deliver(raw,{});s.deliver({internal:true});assert.deepEqual(s.received,[]);
  s.deliver(raw);assert.deepEqual(s.received,[raw]);await s.transport.send(raw);assert.deepEqual(s.sent,[{message:raw,target:'*'}]);
});
test('non-complete result cannot reach SDK as success even with a success-looking payload',async()=>{
  const s=await setup();for(const resultType of ['input_required','task','unknown',null])s.deliver({jsonrpc:'2.0',id:7,result:{resultType,structuredContent:{state:'queued'}}});
  assert.equal(s.received.length,4);for(const r of s.received){assert.equal(r.id,7);assert.equal(r.result,undefined);assert.equal(r.error.code,-32603)}
  assert.deepEqual(s.sent,[]);
});
test('initial non-complete tool result is dropped; legacy and explicitly complete are unchanged',async()=>{
  const s=await setup(),method='ui/notifications/tool-result';
  s.deliver({jsonrpc:'2.0',method,params:{resultType:'input_required',structuredContent:{id:'fixture'}}});
  assert.deepEqual(s.received,[]);assert.equal(s.counts().errors,1);
  for(const params of [{content:[]},{resultType:'complete',content:[]}])s.deliver({jsonrpc:'2.0',method,params});
  assert.equal(s.received.length,2);
});
test('schema rejection and close are fail-closed without re-opening',async()=>{
  const s=await setup();s.deliver({jsonrpc:'2.0',id:null,result:{resultType:'task'}});assert.equal(s.counts().errors,1);assert.deepEqual(s.received,[]);
  await s.transport.close();await s.transport.close();assert.equal(s.counts().closed,1);await assert.rejects(s.transport.send({}));await assert.rejects(s.transport.start());
});
