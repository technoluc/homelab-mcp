import {test} from 'node:test';
import assert from 'node:assert/strict';
import {cupUpdateDetail,inventoryRecovery,createCenter,unpack,parseDomains,countMetric,percentMetric,NAV_GROUPS,SECTIONS,SPECIALISTS,presentationWindow,configurationComparisonValid,jobSchedulerSummary} from './model.mjs';
const id='a'.repeat(64),result={structuredContent:{schema:1,section:'summary',offset:0,status:'ok',snapshot_id:id,stale:false,cup:{stale:true},counts:{hosts:3}}};
const setup=()=>{let calls=[],states=[];const app={connect:async()=>{},getHostContext:()=>({}),close:async()=>{},callServerTool:async arg=>{calls.push(arg);return result}};const session=createCenter(app,s=>states.push(s),()=>({safe:{}}));return {app,session,calls,states}};
test('initial result and trusted bounded read only',async()=>{const {app,session,calls}=setup();app.ontoolresult(result);await session.start();await session.read('summary',0,false);await session.read('invalid',0,true);await session.read('hosts',1,true);assert.equal(calls.length,0);await session.read('summary',0,true);assert.deepEqual(calls,[{name:'homelab_center_page',arguments:{section:'summary',offset:0,snapshot_id:id}}])});
test('mismatched snapshot is not rendered as success',()=>assert.throws(()=>unpack(result,'summary',0,'b'.repeat(64))));
test('no initial result means only explicit reload can read',async()=>{const {session,calls}=setup();await session.start();await session.read('hosts',0,true);assert.equal(calls.length,0);await session.read('summary',0,true,true);assert.equal(calls[0].arguments.snapshot_id,null)});
test('teardown discards late results and forbids new requests',async()=>{const {session,app,calls,states}=setup();app.ontoolresult(result);await session.start();let finish;app.callServerTool=()=>new Promise(r=>finish=r);const p=session.read('summary',0,true);app.onteardown();const n=states.length;finish(result);await p;await session.read('summary',0,true);assert.equal(states.length,n);assert.equal(session.state().phase,'closed');assert.equal(calls.length,0)});
test('unavailable page is explicit and not treated as an empty successful list',()=>assert.equal(unpack({structuredContent:{schema:1,section:'hosts',offset:0,status:'unavailable'}},'hosts',0).status,'unavailable'));

test('specialist is explicit and independent of snapshot',async()=>{const {app,session}=setup();let calls=[];app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:{schema:1,section:'jobs',offset:0,status:'ok',rows:[{state:'queued'}],has_more:false}}};await session.start();await session.specialistRead('jobs',0,false);await session.specialistRead('unknown',0,true);assert.equal(calls.length,0);await session.specialistRead('jobs',0,true);assert.equal(session.state().specialist.rows[0].state,'queued');assert.deepEqual(calls,[{name:'homelab_specialist_page',arguments:{section:'jobs',offset:0}}])});

test('service manager starts from a stored service page and reloads only its own entry',async()=>{const {app,session}=setup();const service={structuredContent:{schema:1,section:'services',offset:0,status:'ok',snapshot_id:id,stale:true,cup:{stale:true},rows:[{name:'fixture'}],total:1,has_more:false}};app.ontoolresult(service);await session.start();assert.equal(session.state().entry,'services');assert.equal(session.state().data.rows[0].name,'fixture');let calls=[];app.callServerTool=async arg=>{calls.push(arg);return service};await session.read('summary',0,true,true);assert.equal(calls.length,0);await session.read('services',0,true,true);assert.deepEqual(calls,[{name:'homelab_center_page',arguments:{section:'services',offset:0,snapshot_id:null}}])});
test('initial service entry rejects arbitrary non-inventory section',async()=>{const {app,session}=setup();app.ontoolresult({structuredContent:{schema:1,section:'unknown',offset:0,status:'ok'}});await session.start();assert.equal(session.state().entry,'summary');assert.equal(session.state().data.status,'unavailable')});

test('host health only from explicit trusted current host row',async()=>{const {app,session}=setup();app.ontoolresult(result);await session.start();let calls=[];app.callServerTool=async arg=>{calls.push(arg);return arg.name==='homelab_center_page'?{structuredContent:{schema:1,section:'hosts',offset:0,status:'ok',snapshot_id:id,stale:false,cup:{stale:true},rows:[{host:'fixture'}],total:1,has_more:false}}:{structuredContent:{schema:1,host:'fixture',status:'partial',observed_at:123,metrics:{cpu_usage_pct:12.5}}}};await session.hostHealth('fixture',true);assert.equal(calls.length,0);await session.read('hosts',0,true);await session.hostHealth('other',true);await session.hostHealth('fixture',false);assert.equal(calls.length,1);await session.hostHealth('fixture',true);assert.equal(calls.length,2);assert.equal(session.state().health.metrics.cpu_usage_pct,12.5);assert.deepEqual(calls[1],{name:'homelab_host_health',arguments:{host:'fixture'}})});

test('service detail requires current exact visible service and trusted click',async()=>{const {app,session}=setup();app.ontoolresult({structuredContent:{schema:1,section:'services',offset:0,status:'ok',snapshot_id:id,stale:false,cup:{stale:true},rows:[{id:'fixture-id'}],total:1,has_more:false}});await session.start();let calls=[];app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:{schema:1,id:'fixture-id',snapshot_id:id,status:'ok',rows:[{managed_native:true}]}}};await session.serviceDetail('unknown',true);await session.serviceDetail('fixture-id',false);assert.equal(calls.length,0);await session.serviceDetail('fixture-id',true);assert.deepEqual(calls,[{name:'homelab_service_detail',arguments:{node_id:'fixture-id',snapshot_id:id}}]);assert.equal(session.state().detail.rows[0].managed_native,true)});

test('batch handoff sends only one read-only proposal with explicit host capability',async()=>{const {app,session}=setup();app.ontoolresult({structuredContent:{schema:1,section:'services',offset:0,status:'ok',preview:false,snapshot_id:id,stale:true,cup:{stale:true},rows:[],total:0,has_more:false}});await session.start();let sends=[];app.getHostCapabilities=()=>({message:{text:{}}});app.sendMessage=async p=>{sends.push(p);return {}};await session.requestProposal('batch_discovery',null,null,false);assert.equal(sends.length,0);await session.requestProposal('batch_discovery',null,null,true);await session.requestProposal('batch_discovery',null,null,true);assert.equal(sends.length,1);assert.ok(sends[0].content[0].text.includes('coolify_batch_discover'));assert.equal(session.state().proposal.status,'accepted_unconfirmed')});
test('preview never asks chat for a production proposal',async()=>{const {app,session}=setup();app.ontoolresult({structuredContent:{schema:1,section:'services',offset:0,status:'ok',preview:true,snapshot_id:id,stale:false,cup:{stale:true},rows:[],total:0,has_more:false}});await session.start();app.sendMessage=()=>{throw Error('Must not send')};await session.requestProposal('batch_discovery',null,null,true);assert.equal(session.state().proposal,null)});
test('Proxmox request is bound to the exact visible non-template guest',async()=>{const {app,session}=setup();app.ontoolresult({...result,structuredContent:{...result.structuredContent,preview:false}});await session.start();app.callServerTool=async()=>({structuredContent:{schema:1,section:'topology_proxmox',offset:0,status:'ok',collection_status:'ok',preview:false,snapshot_id:id,stale:false,cup:{stale:true},rows:[{id:'pve:1:100',kind:'pve_guest',cluster_slot:'1',vmid:100,template:false,state:'running'}],total:1,has_more:false}});await session.read('topology_proxmox',0,true);let sends=[];app.getHostCapabilities=()=>({message:{text:{}}});app.sendMessage=async p=>{sends.push(p);throw Error('Lost reply')};await session.requestProposal('proxmox_power','pve:1:999','shutdown',true);await session.requestProposal('proxmox_power','pve:1:100','start',true);assert.equal(sends.length,0);await session.requestProposal('proxmox_power','pve:1:100','shutdown',true);await session.requestProposal('proxmox_power','pve:1:100','shutdown',true);assert.equal(sends.length,1);assert.ok(sends[0].content[0].text.includes('vmid=100'));assert.equal(session.state().proposal.status,'failed_or_unconfirmed')});

test('migration evidence is scoped to the current exact visible node and stored snapshot',async()=>{const {app,session}=setup();app.ontoolresult(result);await session.start();let calls=[];app.callServerTool=async arg=>{calls.push(arg);return arg.name==='homelab_center_page'?{structuredContent:{schema:1,section:'hosts',offset:0,status:'ok',snapshot_id:id,stale:false,cup:{stale:true},rows:[{id:'host:fixture',host:'fixture'}],total:1,has_more:false}}:{structuredContent:{schema:1,id:'host:fixture',snapshot_id:id,kind:'migration_evidence',status:'ok',rows:[],dependency_count:0,potential_impact_count:0,dependency_offset:0,impact_offset:0,dependency_has_more:false,impact_has_more:false,collection_status:'partial',has_more:false}}};await session.read('hosts',0,true);await session.migrationEvidence('host:other',true);await session.migrationEvidence('host:fixture',false);assert.equal(calls.length,1);await session.migrationEvidence('host:fixture',true);assert.deepEqual(calls[1],{name:'homelab_migration_evidence',arguments:{node_id:'host:fixture',snapshot_id:id}});assert.equal(session.state().detail.collection_status,'partial')});

test('host cancellation closes the view without claiming backend cancellation or sending a new tool call',async()=>{const {app,session}=setup();app.ontoolresult(result);await session.start();let resolve;const calls=[];app.callServerTool=(arg,opts)=>{calls.push({arg,opts});return new Promise(r=>resolve=r)};const pending=session.read('hosts',0,true);app.ontoolcancelled({reason:'host'});assert.equal(session.state().phase,'cancelled');resolve({structuredContent:{schema:1,section:'hosts',offset:0,status:'ok',snapshot_id:id,stale:false,cup:{stale:false},rows:[],total:0,has_more:false}});await pending;await session.read('hosts',0,true);assert.equal(calls.length,1);assert.equal(session.state().data.section,'summary');assert.deepEqual(calls[0].opts,{timeout:8000,maxTotalTimeout:8000,resetTimeoutOnProgress:false,allowInputRequired:true})});
test('input-required response never becomes successful widget data or causes a replay',async()=>{const {app,session}=setup();app.ontoolresult(result);await session.start();let calls=0;app.callServerTool=async()=>{calls++;return {resultType:'input_required',structuredContent:{schema:1,section:'hosts',offset:0,status:'ok',snapshot_id:id,stale:false,cup:{stale:false},rows:[],total:0,has_more:false}}};await session.read('hosts',0,true);assert.equal(calls,1);assert.equal(session.state().data.status,'unavailable')});

test('search passes full-section criteria and confirms echoed selection',async()=>{
 const {app,session}=setup();app.ontoolresult(result);await session.start();let args;
 app.callServerTool=async arg=>{args=arg;return {structuredContent:{schema:1,section:'services',offset:0,status:'ok',snapshot_id:id,stale:false,cup:{stale:true},total:0,has_more:false,rows:[],query:'needle',sort:'name'}}};
 await session.read('services',0,true,false,'needle','name');
 assert.equal(args.arguments.query,'needle');assert.equal(session.state().data.query,'needle');
 await session.read('services',0,true,false,'other','name');
 assert.equal(session.state().data.status,'unavailable');
});
test('explicit refresh does not retry and keeps data on busy response',async()=>{
 const {app,session}=setup();app.ontoolresult(result);await session.start();let calls=0;
 app.callServerTool=async arg=>{calls++;assert.equal(arg.name,'homelab_center_refresh');assert.deepEqual(arg.arguments,{section:'summary'});return {structuredContent:{status:'busy'}}};
 await session.refresh(false);assert.equal(calls,0);
 await session.refresh(true);assert.equal(calls,1);assert.equal(session.state().refreshStatus,'busy');assert.equal(session.state().data.snapshot_id,id);
});

test('native service discovery selects exact candidates and hands off only original approval preparation',async()=>{
 const {app,session}=setup();app.ontoolresult({structuredContent:{schema:1,section:'services',offset:0,status:'unavailable'}});await session.start();
 const calls=[],messages=[];
 app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:{schema:1,status:'ok',cup_last_updated:'2026-12-14T10:00:00Z',max_stacks:1,excluded:[],candidates:[{host:'one',uuid:'abc12345',images:[],components:[],databases:[]},{host:'two',uuid:'def12345',images:[],components:[],databases:[]}]}}};
 app.getHostCapabilities=()=>({message:{text:{}}});app.sendMessage=async p=>{messages.push(p);return {}};
 await session.batchDiscover(false);assert.equal(calls.length,0);
 await session.batchDiscover(true);assert.deepEqual(calls,[{name:'homelab_batch_candidates',arguments:{}}]);
 session.selectBatch(['abc12345'],false);assert.deepEqual(session.state().selected,[]);
 session.selectBatch(['abc12345','def12345'],true);assert.deepEqual(session.state().selected,[]);
 session.selectBatch(['unknown1'],true);assert.deepEqual(session.state().selected,[]);
 session.selectBatch(['def12345'],true);assert.deepEqual(session.state().selected,['def12345']);
 session.selectBatch([],true);assert.deepEqual(session.state().selected,[]);
 session.toggleBatch('abc12345',false);assert.deepEqual(session.state().selected,[]);
 session.toggleBatch('unknown1',true);session.toggleBatch('abc12345',true);session.toggleBatch('def12345',true);
 assert.deepEqual(session.state().selected,['abc12345']);
 await session.requestProposal('batch_selection',null,null,true);await session.requestProposal('batch_selection',null,null,true);
 assert.equal(messages.length,1);assert.ok(messages[0].content[0].text.includes('targets=[["one","abc12345"]]'));
 assert.ok(messages[0].content[0].text.includes('coolify_batch_prepare'));assert.equal(calls.length,1);
});
test('native batch discovery failure or incomplete result has no actionable selection',async()=>{
 const {app,session}=setup();app.ontoolresult({structuredContent:{schema:1,section:'services',offset:0,status:'unavailable'}});await session.start();
 app.callServerTool=async()=>({resultType:'input_required',structuredContent:{schema:1,status:'ok',candidates:[]}});
 await session.batchDiscover(true);assert.equal(session.state().batch.status,'unavailable');
 session.toggleBatch('abc12345',true);assert.deepEqual(session.state().selected,[]);
 await session.requestProposal('batch_selection',null,null,true);assert.equal(session.state().proposal,null);
});
test('malformed nested CUP rows never become selectable',async()=>{
 const {app,session}=setup();app.ontoolresult({structuredContent:{schema:1,section:'services',offset:0,status:'unavailable'}});await session.start();
 app.callServerTool=async()=>({structuredContent:{schema:1,status:'ok',cup_last_updated:'2026-12-14T10:00:00Z',max_stacks:8,excluded:[],candidates:[{host:'one',uuid:'abc12345',images:[null],components:[],databases:[]}]}});
 await session.batchDiscover(true);assert.equal(session.state().batch.status,'unavailable');
});
test('live runtime inspection is explicitly scoped to visible service',async()=>{
 const {app,session}=setup();app.ontoolresult({structuredContent:{schema:1,section:'services',offset:0,status:'ok',snapshot_id:id,stale:true,cup:{stale:true},rows:[{id:'exact',kind:'compose'}],total:1,has_more:false}});await session.start();
 const calls=[];app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:{schema:1,id:'exact',snapshot_id:id,status:'ok',kind:'runtime',rows:[{health:'unhealthy'}]}}};
 await session.serviceDetail('other',true,'runtime');await session.serviceDetail('exact',false,'runtime');
 assert.equal(calls.length,0);
 await session.serviceDetail('exact',true,'runtime');assert.deepEqual(calls,[{name:'homelab_service_runtime',arguments:{node_id:'exact',snapshot_id:id}}]);
 assert.equal(session.state().detail.rows[0].health,'unhealthy');
});


test('domain diff syntax mirrors existing route contract',()=>{
 assert.deepEqual(parseDomains('https://b.example.test:8080\nhttps://a.example.test'),['https://a.example.test','https://b.example.test:8080']);
 assert.deepEqual(parseDomains(''),[]);
 for(const invalid of ['https://a.example.test:0','https://a.example.test/x','https://user:pass@a.example.test','https://a.example.test https://a.example.test:443','http://a.example.test'])assert.equal(parseDomains(invalid),null);
});
test('exact runtime and configuration actions use original human approval, deduplicate identical prompts only',async()=>{
 const {app,session}=setup();app.ontoolresult({structuredContent:{schema:1,section:'services',offset:0,status:'ok',preview:false,snapshot_id:id,stale:true,cup:{stale:true},rows:[{id:'exact',kind:'compose',host:'one'}],total:1,has_more:false}});await session.start();
 const container='b'.repeat(64),messages=[];
 app.getHostCapabilities=()=>({message:{text:{}}});app.sendMessage=async p=>{messages.push(p.content[0].text);return {}};
 app.callServerTool=async arg=>({structuredContent:{schema:1,id:'exact',snapshot_id:id,status:'ok',kind:'runtime',host:'one',service_uuid:'abc12345',rows:[{id:container}]}});
 await session.serviceDetail('exact',true,'runtime');
 await session.requestProposal('container_lifecycle','exact',{container:'c'.repeat(64),action:'stop'},true);
 await session.requestProposal('container_lifecycle','exact',{container,action:'restart'},true);
 await session.requestProposal('container_lifecycle','exact',{container,action:'restart'},true);
 await session.requestProposal('service_update','exact',null,true);
 assert.equal(messages.length,2);assert.ok(messages[0].includes('prepare_container_action'));assert.ok(messages[1].includes('coolify_update'));
 app.callServerTool=async()=>({structuredContent:{schema:1,id:'exact',snapshot_id:id,status:'ok',kind:'configuration',host:'one',service_uuid:'abc12345',rows:[{managed_native:true}],applications:[{component:'app',application_uuid:'app12345',domains:['https://a.example.test'] }]}});
 await session.serviceDetail('exact',true);
 await session.requestProposal('service_configure','exact',{component:'app',input:'https://a.example.test'},true);
 await session.requestProposal('service_configure','exact',{component:'app',input:'https://b.example.test:8080'},true);
 assert.equal(messages.length,3);assert.ok(messages[2].includes('coolify_configure_service'));assert.ok(messages[2].includes('domains=["https://b.example.test:8080"]'));assert.ok(messages[2].includes('Geen automatische deployment'));
});
test('explicit route probe retains configuration and only accepts exact route result',async()=>{
 const {app,session}=setup();app.ontoolresult({structuredContent:{schema:1,section:'services',offset:0,status:'ok',preview:false,snapshot_id:id,stale:true,cup:{stale:true},rows:[{id:'exact',kind:'compose',host:'one'}],total:1,has_more:false}});await session.start();
 let calls=[];
 app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:{schema:1,id:'exact',snapshot_id:id,status:'ok',kind:'configuration',host:'one',service_uuid:'abc12345',rows:[{managed_native:true}],applications:[{component:'app',application_uuid:'app12345',domains:['https://a.example.test']}]}}};
 await session.serviceDetail('exact',true);
 await session.serviceEndpoint('app','https://other.example.test','/',true);
 await session.serviceEndpoint('app','https://a.example.test','/',false);
 assert.equal(calls.length,1);
 app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:{schema:1,id:'exact',snapshot_id:id,status:'ok',kind:'endpoint',host:'one',service_uuid:'abc12345',component:'app',domain:'https://a.example.test',path:'/',rows:[{http_status:401}]}}};
 await session.serviceEndpoint('app','https://a.example.test','/',true);
 assert.equal(calls.length,2);assert.equal(session.state().endpoint.rows[0].http_status,401);assert.equal(session.state().detail.kind,'configuration');
});


test('exact selected job supports original apply and fresh target postflight without mutation',async()=>{
 const {app,session}=setup();app.ontoolresult({...result,structuredContent:{...result.structuredContent,preview:false}});await session.start();
 const actionId='x'.repeat(32),calls=[],messages=[];
 app.getHostCapabilities=()=>({message:{text:{}}});app.sendMessage=async p=>{messages.push(p.content[0].text);return {}};
 app.callServerTool=async arg=>{calls.push(arg);if(arg.name==='homelab_specialist_page')return {structuredContent:{schema:1,section:'jobs',offset:0,status:'ok',rows:[{id:actionId}],has_more:false}};if(arg.name==='homelab_job_evidence')return {structuredContent:{schema:1,kind:'job',id:actionId,status:'ok',rows:[{state:'succeeded'}],targets:[{host:'one',service_uuid:'abc12345'}],can_request_configuration_apply:true}};return {structuredContent:{schema:1,kind:'job_postflight',id:actionId,status:'ok',host:'one',service_uuid:'abc12345',matches_recorded_runtime:null,rows:[]}}};
 await session.specialistRead('jobs',0,true);
 await session.jobDetail('z'.repeat(32),true);
 await session.jobDetail(actionId,false);
 assert.equal(calls.length,1);
 await session.jobDetail(actionId,true);
 await session.jobPostflight('wrong','abc12345',true);
 await session.jobPostflight('one','abc12345',true);
 assert.equal(calls.length,3);assert.equal(session.state().postflight.matches_recorded_runtime,null);
 await session.requestProposal('job_apply',actionId,null,true);
 await session.requestProposal('job_apply',actionId,null,true);
 await session.requestProposal('job_dashboard',actionId,null,true);
 assert.equal(messages.length,2);assert.ok(messages[0].includes('configuration_action_id="'+actionId+'"'));assert.ok(messages[1].includes('job_dashboard'));
});


test('Igir navigation and read are exact, scoped and export only via original approval',async()=>{
 const {app,session}=setup();app.ontoolresult({...result,structuredContent:{...result.structuredContent,preview:false}});await session.start();
 const calls=[],messages=[],path='runs/20261127T090430Z-20858/console.log',dir=path.slice(0,path.lastIndexOf('/'));
 app.getHostCapabilities=()=>({message:{text:{}}});app.sendMessage=async p=>{messages.push(p.content[0].text);return {}};
 app.callServerTool=async arg=>{calls.push(arg);const a=arg.arguments;if(arg.name==='homelab_igir_browse')return {structuredContent:{schema:1,section:'igir_reports',status:'ok',directory:a.directory,offset:a.offset,rows:a.directory==='runs'?[{kind:'directory',path:dir}]:[{kind:'file',path}],has_more:false}};
 return {structuredContent:{schema:1,kind:'igir_report',status:'ok',path:a.path,block:a.block,tail:a.tail,blocks:4,next_block:null,size_bytes_observed:10,text:'<script>untrusted</script>',summary:null,export_path:'/share/Library/igir/'+path,export_within_limit:true}}};
 await session.igirBrowse('runs',0,false);await session.igirBrowse('../secret',0,true);assert.equal(calls.length,0);
 await session.igirBrowse('runs',0,true);await session.igirBrowse(dir,0,true);
 await session.igirRead('other',0,false,true);await session.igirRead(path,0,false,false);assert.equal(calls.length,2);
 await session.igirRead(path,0,false,true);assert.equal(session.state().igirReport.text,'<script>untrusted</script>');
 await session.requestProposal('igir_export',path,null,true);await session.requestProposal('igir_export',path,null,true);
 assert.equal(messages.length,1);assert.ok(messages[0].includes('file_download'));assert.ok(messages[0].includes('/share/Library/igir/'+path));assert.ok(!messages[0].includes('<script>'));
 await session.igirBrowse('runs',0,true);assert.equal(session.state().igirReport,null);
});


test('latest Igir run is an explicit directory candidate, not a process or mutation',async()=>{
 const {app,session}=setup();app.ontoolresult({...result,structuredContent:{...result.structuredContent,preview:false}});await session.start();
 const calls=[],dir='runs/20261206T213136Z-23973';
 app.callServerTool=async arg=>{calls.push(arg);if(arg.name==='homelab_igir_latest')return {structuredContent:{schema:1,kind:'igir_latest',status:'ok',run:dir,pid_observation:'exists_identity_unverified'}};return {structuredContent:{schema:1,section:'igir_reports',status:'ok',directory:arg.arguments.directory,offset:arg.arguments.offset,rows:[],has_more:false}}};
 await session.igirBrowse('reports',0,true);
 await session.igirLatest(false);assert.equal(calls.length,1);
 await session.igirLatest(true);assert.equal(session.state().igirLatest.pid_observation,'exists_identity_unverified');
 await session.igirBrowse(dir,0,true);assert.equal(calls.length,3);assert.equal(session.state().specialist.directory,dir);
});


test('queued transfer withdrawal needs exact private capability and separate trusted confirmation',async()=>{
 const {app,session}=setup();app.ontoolresult({...result,structuredContent:{...result.structuredContent,preview:false}});await session.start();
 const actionId='x'.repeat(32),nonce='n'.repeat(43),calls=[];
 let withdrawn=false;
 const evidence=()=>({structuredContent:{schema:1,kind:'job',id:actionId,status:'ok',host:'one',action:'file_page',job_state:withdrawn?'rejected':'queued',rows:[{outcome:withdrawn?'cancelled_before_execution':null}],targets:[]}});
 app.callServerTool=async arg=>{calls.push(arg);if(arg.name==='homelab_specialist_page')return {structuredContent:{schema:1,section:'jobs',offset:0,status:'ok',rows:[{id:actionId}],has_more:false}};if(arg.name==='homelab_job_evidence')return evidence();if(arg.name==='homelab_transfer_cancel_offer')return {structuredContent:{id:actionId,status:'ready',host:'one',action:'file_page',expires:123},_meta:{cancel_nonce:nonce}};withdrawn=true;throw Error('Lost confirmation response')};
 await session.specialistRead('jobs',0,true);await session.jobDetail(actionId,true);
 await session.jobCancelOffer(false);await session.jobCancelConfirm(true);assert.equal(calls.length,2);
 await session.jobCancelOffer(true);assert.equal(session.state().cancelReview.status,'ready');assert.ok(!JSON.stringify(session.state()).includes(nonce));
 await session.jobCancelConfirm(false);assert.equal(calls.length,3);
 await session.jobCancelConfirm(true);
 assert.deepEqual(calls[3],{name:'homelab_transfer_cancel_confirm',arguments:{action_id:actionId,cancel_token:nonce}});
 assert.equal(calls[4].name,'homelab_job_evidence');assert.equal(session.state().cancelReview.status,'cancelled_before_execution');
 await session.jobCancelConfirm(true);assert.equal(calls.length,5);
});


test('withdrawal offer without private metadata cannot dispatch cancellation',async()=>{
 const {app,session}=setup();app.ontoolresult({...result,structuredContent:{...result.structuredContent,preview:false}});await session.start();
 const actionId='x'.repeat(32),calls=[];
 app.callServerTool=async arg=>{calls.push(arg);if(arg.name==='homelab_specialist_page')return {structuredContent:{schema:1,section:'jobs',offset:0,status:'ok',rows:[{id:actionId}],has_more:false}};if(arg.name==='homelab_job_evidence')return {structuredContent:{schema:1,kind:'job',id:actionId,status:'ok',host:'one',action:'file_download',job_state:'queued',rows:[],targets:[]}};return {structuredContent:{id:actionId,status:'ready',host:'one',action:'file_download',expires:123,cancel_nonce:'n'.repeat(43)}}};
 await session.specialistRead('jobs',0,true);await session.jobDetail(actionId,true);await session.jobCancelOffer(true);
 assert.equal(session.state().cancelReview.status,'unavailable');
 await session.jobCancelConfirm(true);assert.equal(calls.length,3);
 assert.ok(!JSON.stringify(session.state()).includes('n'.repeat(43)));
});

test('overview distinguishes configured hosts, partial zero and stale CUP',()=>{
 const d={collection_status:'partial',stale:false,cup:{stale:true},counts:{hosts:6,containers:0,services:4,warnings:0,cup_rows:0}};
 assert.deepEqual(countMetric(d,'hosts'),{value:'6',hint:'Geconfigureerd',kind:'known'});
 assert.equal(countMetric(d,'containers').value,'—');
 assert.equal(countMetric(d,'warnings').kind,'unknown');
 assert.equal(countMetric(d,'services').value,'4');
 assert.equal(countMetric(d,'services').kind,'partial');
 assert.equal(countMetric(d,'cup_rows').value,'—');
});
test('confirmed zero is distinct from missing data or historical collection',()=>{
 const d={collection_status:'ok',stale:false,cup:{stale:false},counts:{containers:0,cup_rows:0,services:null}};
 assert.equal(countMetric(d,'containers').value,'0');
 assert.equal(countMetric(d,'cup_rows').value,'0');
 assert.equal(countMetric(d,'services').kind,'unknown');
 assert.equal(countMetric({...d,stale:true},'containers').kind,'partial');
 assert.equal(countMetric({...d,collection_status:'unknown'},'containers').value,'—');
 assert.equal(countMetric({...d,counts:{containers:-1}},'containers').value,'—');
});

test('host meters never turn missing, nonfinite or out-of-range values into measurements',()=>{
 for(const bad of [null,undefined,NaN,Infinity,-1,101,'50'])assert.deepEqual(percentMetric(bad),{value:null,text:'—'});
 assert.deepEqual(percentMetric(0),{value:0,text:'0%'});
 assert.deepEqual(percentMetric(100),{value:100,text:'100%'});
 assert.deepEqual(percentMetric(12.5),{value:12.5,text:'12,5%'});
});

test('all original inventory and specialist routes remain in the grouped navigation exactly once',()=>{
  const keys=NAV_GROUPS.flatMap(g=>g.sections);
  assert.deepEqual([...keys].sort(),[...Object.keys(SECTIONS),...Object.keys(SPECIALISTS)].sort());
  assert.equal(new Set(keys).size,keys.length);
});
test('compact windows present every row, preserve source offsets, and clamp stale local pages',()=>{
  const rows=Array.from({length:25},(_,i)=>({id:i}));
  assert.deepEqual(Array.from({length:5},(_,i)=>presentationWindow(rows,i).items).flat().map(x=>x.index),rows.map(r=>r.id));
  assert.equal(presentationWindow(rows,99).index,4);
  assert.equal(presentationWindow(rows,-1).index,0);
  assert.equal(presentationWindow([],4).items.length,0);
  assert.deepEqual(presentationWindow(rows,2).items.map(x=>x.row.id),[12,13,14,15,16,17]);
});
test('back from detail does not call remote tools and cannot clear an in-flight request',async()=>{
  const {app,session}=setup();app.ontoolresult(result);await session.start();
  let calls=[];app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:{...result.structuredContent,section:'hosts',rows:[{host:'fixture'}],total:1,has_more:false}}};
  await session.read('hosts',0,true);
  let finish;app.callServerTool=arg=>{calls.push(arg);return new Promise(r=>finish=r)};
  const p=session.hostHealth('fixture',true);
  assert.equal(session.closeDetails(true),false);
  finish({structuredContent:{schema:1,host:'fixture',status:'ok',observed_at:123,metrics:{cpu_usage_pct:12}}});await p;
  assert.equal(session.state().health.metrics.cpu_usage_pct,12);
  assert.equal(session.closeDetails(false),false);
  assert.equal(session.closeDetails(true),true);
  assert.equal(session.state().health,null);
  assert.equal(session.state().data.rows[0].host,'fixture');
  assert.equal(calls.length,2);
});

test('live approval inbox filters and pages beyond historical limit',async()=>{
 const {app,session}=setup();app.ontoolresult({...result,structuredContent:{...result.structuredContent,preview:false}});await session.start();
 const calls=[];app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:{schema:1,section:'jobs',offset:arg.arguments.offset,status:'ok',filter:arg.arguments.job_filter,rows:[],has_more:false,total:12000}}};
 await session.specialistRead('jobs',10025,true,'pending');
 assert.deepEqual(calls[0].arguments,{section:'jobs',offset:10025,job_filter:'pending'});
 assert.equal(session.state().specialist.status,'ok');assert.equal(session.state().specialist.total,12000);
 await session.specialistRead('jobs',0,true,'unknown');assert.equal(calls.length,1);
});
test('pending original card reopen and generic withdrawal require trusted exact action',async()=>{
 const {app,session}=setup();app.ontoolresult({...result,structuredContent:{...result.structuredContent,preview:false}});await session.start();
 const actionId='x'.repeat(32),nonce='n'.repeat(43),calls=[],messages=[];let rejected=false;
 app.getHostCapabilities=()=>({message:{text:{}}});app.sendMessage=async p=>{messages.push(p.content[0].text);return {}};
 app.callServerTool=async arg=>{calls.push(arg);if(arg.name==='homelab_specialist_page')return {structuredContent:{schema:1,section:'jobs',offset:0,status:'ok',filter:'pending',rows:[{id:actionId}],has_more:false}};
 if(arg.name==='homelab_job_evidence')return {structuredContent:{schema:1,kind:'job',id:actionId,status:'ok',host:'one',action:'ssh',job_state:rejected?'rejected':'pending',expires:Math.floor(Date.now()/1000)+600,rows:[{outcome:rejected?'rejected_before_approval':null}],targets:[]}};
 if(arg.name==='homelab_action_cancel_offer')return {structuredContent:{id:actionId,status:'ready',host:'one',action:'ssh',expires:123,expected_state:'pending'},_meta:{cancel_nonce:nonce}};
 rejected=true;throw Error('response lost')};
 await session.specialistRead('jobs',0,true,'pending');await session.jobDetail(actionId,true);
 await session.requestProposal('job_dashboard',actionId,null,true);assert.equal(messages.length,0);
 await session.requestProposal('approval_card',actionId,null,true);assert.equal(messages.length,1);assert.ok(messages[0].includes(actionId));
 await session.jobCancelOffer(true);assert.equal(session.state().cancelReview.expected_state,'pending');assert.ok(!JSON.stringify(session.state()).includes(nonce));
 await session.jobCancelConfirm(false);assert.equal(calls.length,3);await session.jobCancelConfirm(true);
 assert.deepEqual(calls[3],{name:'homelab_action_cancel_confirm',arguments:{action_id:actionId,cancel_token:nonce}});
 assert.equal(session.state().cancelReview.status,'rejected_before_approval');await session.jobCancelConfirm(true);assert.equal(calls.length,5);
});


test('active transfer stop uses exact private capability and distinguishes request from closure',async()=>{
 const {app,session}=setup();app.ontoolresult({...result,structuredContent:{...result.structuredContent,preview:false}});await session.start();
 const actionId='x'.repeat(32),nonce='n'.repeat(43),calls=[];
 app.callServerTool=async arg=>{calls.push(arg);if(arg.name==='homelab_specialist_page')return {structuredContent:{schema:1,section:'jobs',offset:0,status:'ok',rows:[{id:actionId}],has_more:false}};
 if(arg.name==='homelab_job_evidence')return {structuredContent:{schema:1,kind:'job',id:actionId,status:'ok',host:'one',action:'file_page',job_state:'executing',can_stop_transfer:true,transfer_session_phase:'ready',rows:[],targets:[]}};
 if(arg.name==='homelab_active_transfer_stop_offer')return {structuredContent:{id:actionId,status:'ready',host:'one',action:'file_page',expected_state:'executing',expires:123},_meta:{cancel_nonce:nonce}};
 return {structuredContent:{id:actionId,status:'stop_requested',session:{phase:'ready'}}}};
 await session.specialistRead('jobs',0,true);await session.jobDetail(actionId,true);
 await session.jobCancelOffer(false);await session.jobCancelConfirm(true);assert.equal(calls.length,2);
 await session.jobCancelOffer(true);assert.equal(session.state().cancelReview.active,true);
 assert.ok(!JSON.stringify(session.state()).includes(nonce));
 await session.jobCancelConfirm(true);
 assert.deepEqual(calls[3],{name:'homelab_active_transfer_stop_confirm',arguments:{action_id:actionId,cancel_token:nonce}});
 assert.equal(session.state().cancelReview.status,'stop_requested');
 assert.equal(session.state().job.job_state,'executing');
 await session.jobCancelConfirm(true);assert.equal(calls.length,5);
});

test('stored snapshot pagination reaches past old offset ceiling without changing specialist contracts',async()=>{
 const {app,session}=setup();app.ontoolresult(result);await session.start();let calls=[];
 app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:{schema:1,section:'services',offset:arg.arguments.offset,status:'ok',snapshot_id:id,stale:false,cup:{stale:true},rows:[],total:10025,has_more:false}}};
 await session.read('services',10025,true);assert.equal(session.state().data.status,'ok');assert.equal(calls[0].arguments.offset,10025);
 await session.read('services',2**53,true);await session.specialistRead('igir_reports',10025,true);assert.equal(calls.length,1);
});


test('stored output navigates exact byte pages, rejects wrong identity and never sends log text',async()=>{
 const {app,session}=setup();app.ontoolresult({...result,structuredContent:{...result.structuredContent,preview:false}});await session.start();
 const actionId='j'.repeat(32),runId='r'.repeat(32),calls=[],messages=[];let wrong=false;
 app.getHostCapabilities=()=>({message:{text:{}}});app.sendMessage=async p=>{messages.push(p.content[0].text);return {}};
 app.callServerTool=async arg=>{calls.push(arg);const a=arg.arguments;
   if(arg.name==='homelab_specialist_page')return {structuredContent:{schema:1,section:'jobs',offset:0,status:'ok',rows:[{id:actionId}],has_more:false}};
   if(arg.name==='homelab_job_evidence')return {structuredContent:{schema:1,kind:'job',id:actionId,status:'ok',job_state:'succeeded',rows:[{output_run:runId,output_state:'complete'}],targets:[]}};
   return {structuredContent:{schema:1,kind:'job_output',id:actionId,run_id:wrong?'x'.repeat(32):runId,offset:a.offset,status:'ok',state:'complete',sanitized:true,text:a.offset?'log':'é',bytes:a.offset?3:2,available_bytes:5,next_offset:a.offset?null:2,sha256:id}};
 };
 await session.specialistRead('jobs',0,true);await session.jobDetail(actionId,true);
 await session.jobOutput('x'.repeat(32),'start',true);await session.jobOutput(runId,'start',false);assert.equal(calls.length,2);
 await session.jobOutput(runId,'start',true);assert.equal(session.state().output.text,'é');
 await session.jobOutput(runId,'next',true);assert.equal(calls.at(-1).arguments.offset,2);assert.equal(session.state().output.text,'log');
 await session.jobOutput(runId,'previous',true);assert.equal(session.state().output.offset,0);
 await session.requestProposal('job_output_download',actionId,runId,true);assert.equal(messages.length,1);assert.ok(messages[0].includes('job_output_download'));assert.ok(!messages[0].includes('é'));
 wrong=true;await session.jobOutput(runId,'refresh',true);assert.equal(session.state().output.status,'unavailable');
 session.closeDetails(true);assert.equal(session.state().output,null);
});

test('service observations distinguish unknown and historical CUP and batch filter matches images',async()=>{
 const {serviceObservationLabel,batchMatches}=await import('./model.mjs');
 assert.match(serviceObservationLabel({}),/geen bevestigde/);
 assert.match(serviceObservationLabel({runtime_containers:4,runtime_running:3,cup_pairs_observed:3,cup_updates_observed:1,cup_unknown_observed:1,cup_historical:true}),/3\/4.*historisch.*1 onbekend/);
 const a={name:'App',host:'one',uuid:'abc12345',images:[{image:'test:latest'}]},b={name:'DB',host:'two',uuid:'def12345',images:[]};
 assert.deepEqual(batchMatches([a,b],' TEST '),[a]);assert.deepEqual(batchMatches([a,b],'two'),[b]);
});

test('migration evidence pages independently with exact snapshot and validated counts',async()=>{
 const {app,session}=setup();app.ontoolresult(result);await session.start();let calls=[];
 app.callServerTool=async arg=>{calls.push(arg);const a=arg.arguments;if(arg.name==='homelab_center_page')return {structuredContent:{schema:1,section:'hosts',offset:0,status:'ok',snapshot_id:id,stale:false,cup:{stale:true},rows:[{id:'host:fixture'}],total:1,has_more:false}};
 const offset=a.dependency_offset??0;return {structuredContent:{schema:1,id:a.node_id,snapshot_id:id,kind:'migration_evidence',status:'ok',rows:Array.from({length:offset?1:25},(_,i)=>({relationship:'direct_dependency',id:String(i+offset)})),dependency_count:26,potential_impact_count:0,dependency_offset:offset,impact_offset:0,dependency_has_more:offset===0,impact_has_more:false,collection_status:'partial',has_more:offset===0}}};
 await session.read('hosts',0,true);await session.migrationEvidence('host:fixture',true,25,0);assert.equal(calls.length,1);
 await session.migrationEvidence('host:fixture',true);assert.equal(session.state().detail.rows.length,25);
 await session.migrationEvidence('host:fixture',true,25,0);assert.equal(session.state().detail.rows.length,1);assert.equal(calls.at(-1).arguments.dependency_offset,25);
 await session.migrationEvidence('host:fixture',true,50,0);assert.equal(calls.length,3);
});


test('configuration comparison cannot imply a tested rollback or unknown fields',()=>{
 const fields=Object.fromEntries(['raw_compose','generated_compose','environment_metadata','placement','component_inventory','route_configuration','database_exposure','service_name'].map(k=>[k,'match']));
 const c={status:'match',baseline_action_id:'a'.repeat(32),previous_action_id:null,rollback_verified:false,fields};
 assert.ok(configurationComparisonValid(c));
 assert.ok(configurationComparisonValid({...c,fields:{...fields,generated_compose:'changed'}}));
 assert.ok(configurationComparisonValid({...c,status:'changed',fields:{...fields,route_configuration:'changed'}}));
 assert.ok(!configurationComparisonValid({...c,rollback_verified:true}));
 assert.ok(!configurationComparisonValid({...c,status:'changed'}));
 assert.ok(!configurationComparisonValid({...c,fields:{...fields,raw:'secret'}}));
 assert.ok(!configurationComparisonValid({...c,previous_action_id:c.baseline_action_id}));
});

test('compact evidence traverses every received row and resets on replacement observation',async()=>{
 const {evidenceWindow,evidenceSummary}=await import('./model.mjs');
 const rows=Array.from({length:251},(_,i)=>({id:String(i),name:'Container '+i,state:i===1?null:'running',health:i===0?'unhealthy':null,tag:'fixture:latest'}));
 let state=null,all=[];
 for(let page=0;;page++){
   const w=evidenceWindow(rows,state);all.push(...w.items.map(x=>x.row));
   assert.equal(w.index,page);assert.ok(w.items.length<=6);
   if(w.index===w.last)break;
   state={rows,page:page+1,selected:null};
 }
 assert.deepEqual(all,rows);
 const selected={rows,page:1,selected:7};assert.equal(evidenceWindow(rows,selected).selected,7);
 assert.equal(evidenceWindow(rows,{...selected,selected:0}).selected,null);
 assert.equal(evidenceWindow([...rows].reverse(),selected).index,0);assert.equal(evidenceWindow([...rows],selected).selected,null);
 assert.match(evidenceSummary(rows[0],'runtime').context,/unhealthy/);
 assert.match(evidenceSummary(rows[1],'runtime').context,/Status: onbekend.*Health: onbekend/);
 assert.deepEqual(evidenceSummary({environment_key:'TZ'},'configuration'),{title:'TZ',context:'Goedgekeurde sleutelnaam; geen waarde'});
 assert.match(evidenceSummary({approved_env_key_count:0,approved_env_matches:null},'configuration').context,/0.*onbekend/);
 assert.match(evidenceSummary({id:'target',relationship:'potential_downstream_impact'},'migration_evidence').context,/Mogelijke vervolgimpact/);
 assert.equal(evidenceSummary({component:'app',domains:[]},'routes').context,'0 opgeslagen HTTPS-routes');
});
test('large exact runtime observation stays readable without further requests',async()=>{
 const {app,session}=setup();app.ontoolresult({structuredContent:{schema:1,section:'services',offset:0,status:'ok',snapshot_id:id,stale:false,cup:{stale:true},rows:[{id:'exact',kind:'compose'}],total:1,has_more:false}});await session.start();
 const {evidenceWindow}=await import('./model.mjs');const rows=Array.from({length:251},(_,i)=>({id:String(i),name:'Container '+i}));let calls=0,invalid=false;
 app.callServerTool=async()=>{calls++;return {structuredContent:{schema:1,id:'exact',snapshot_id:id,status:'ok',kind:'runtime',rows:invalid?[null]:rows}}};
 await session.serviceDetail('exact',true,'runtime');assert.equal(session.state().detail.rows.length,251);
 const w=evidenceWindow(session.state().detail.rows,{rows:session.state().detail.rows,page:41,selected:250});assert.equal(w.items.length,5);assert.equal(w.selected,250);assert.equal(calls,1);
 invalid=true;await session.serviceDetail('exact',true,'runtime');assert.equal(session.state().detail.status,'unavailable');
});

test('deployment pagination stays scoped to selected application and exact returned offset',async()=>{
 const {app,session}=setup();app.ontoolresult({structuredContent:{schema:1,section:'services',offset:0,status:'ok',snapshot_id:id,stale:false,cup:{stale:true},rows:[{id:'git-one',kind:'git'},{id:'git-two',kind:'git'}],total:2,has_more:false}});await session.start();
 const calls=[];let mismatch=false;
 app.callServerTool=async arg=>{calls.push(arg);const a=arg.arguments,offset=a.deployment_offset??0;return {structuredContent:{schema:1,id:a.node_id,snapshot_id:id,status:'ok',kind:'deployments',coverage:'live_deployment_page_not_immutable_history',deployment_offset:mismatch?0:offset,has_more:offset<10,rows:Array.from({length:offset===10?1:5},(_,i)=>({deployment_uuid:'fixture-'+(offset+i)}))}}};
 await session.serviceDetail('git-one',true,'detail',5);assert.equal(calls.length,0);
 await session.serviceDetail('git-one',true);assert.equal(session.state().detail.deployment_offset,0);
 await session.serviceDetail('git-two',true,'detail',5);await session.serviceDetail('git-one',false,'detail',5);await session.serviceDetail('git-one',true,'detail',10);await session.serviceDetail('git-one',true,'runtime',5);assert.equal(calls.length,1);
 await session.serviceDetail('git-one',true,'detail',5);assert.equal(session.state().detail.deployment_offset,5);assert.equal(calls.at(-1).arguments.deployment_offset,5);
 await session.serviceDetail('git-one',true,'detail',10);assert.equal(session.state().detail.rows.length,1);
 await session.serviceDetail('git-one',true,'detail',15);assert.equal(calls.length,3);
 await session.serviceDetail('git-one',true,'detail',5);assert.equal(session.state().detail.deployment_offset,5);
 await session.serviceDetail('git-one',true,'detail',0);assert.equal(session.state().detail.deployment_offset,0);
 mismatch=true;await session.serviceDetail('git-one',true,'detail',5);assert.equal(session.state().detail.status,'unavailable');
});
test('compact inventory distinguishes CUP image observations from eligibility and missing measurements',async()=>{
 const {inventoryRowSummary}=await import('./model.mjs');
 const row={host:'fixture',image:'test/image:latest',type:'version',status:'update_available',current_version:'1',new_version:'2',historical_only:true};
 const historical=inventoryRowSummary(row,'cup_updates');assert.equal(historical.title,row.image);assert.match(historical.context,/Historische CUP-observatie.*1 → 2/);assert.doesNotMatch(historical.context,/CUP meldt update/);
 assert.match(inventoryRowSummary({...row,historical_only:false},'cup_updates').context,/CUP meldt update/);
 assert.match(inventoryRowSummary({...row,historical_only:false,type:'digest'},'cup_updates').context,/Digestwijziging gemeld/);
 assert.match(inventoryRowSummary({image:'test'},'cup_updates').context,/Historische/);
 assert.match(inventoryRowSummary({host:'fixture',docker_status:'partial'},'hosts').context,/Docker: partial.*Mounts: onbekend/);
 assert.match(inventoryRowSummary({name:'App'},'services').context,/geen bevestigde observatie/);
});
test('task rows use readable approval-card wording without upgrading state or hiding unknown kinds',async()=>{
 const {inventoryRowSummary,jobRowSummary}=await import('./model.mjs');
 const id='Ab_-'.repeat(8);
 const backup=inventoryRowSummary({id,host:'node-a',action:'routine_volume_backup',state:'failed_or_unknown',expires:1},'jobs');
 assert.equal(backup.title,'Routine: volumeback-up');assert.equal(backup.context,'Mislukt of resultaat onzeker · Server: node-a · ID Ab_-Ab_-');
 assert.doesNotMatch(backup.context,/geslaagd|failed_or_unknown/);
 assert.equal(jobRowSummary({id,host:'h',action:'shell',state:'pending'}).context,'Wacht op jouw goedkeuring · Server: h · ID Ab_-Ab_-');
 for(const [state,label] of [['queued','Goedgekeurd · wacht op uitvoering'],['executing','Bezig met uitvoeren'],['succeeded','Uitvoering geslaagd'],['rejected','Afgewezen · niet uitgevoerd'],['expired','Verlopen · niet uitgevoerd']])
  assert.ok(jobRowSummary({action:'file_download',state,host:'h'}).context.startsWith(label+' · '),state);
 // Unknown kind (e.g. a newer server) remains explicitly unknown, raw kind visible, never a known label.
 const other=jobRowSummary({id,host:'pve',action:'future_kind',state:'queued'});
 assert.equal(other.title,'Overige taak');assert.match(other.context,/Soort: future_kind/);
 assert.equal(jobRowSummary({id,host:'pve',action:'proxmox_vm_create',state:'queued'}).title,'Ubuntu-VM aanmaken');
 // Malformed or missing fields never become a success or a fabricated server/id.
 const bad=jobRowSummary({id:'short',action:{},state:'done',host:''});
 assert.equal(bad.title,'Taak');assert.equal(bad.context,'Status onbekend · Server onbekend');
 assert.equal(jobRowSummary({action:'toString',state:'constructor'}).title,'Overige taak');
 assert.equal(jobRowSummary({action:'toString',state:'constructor'}).context,'Status onbekend · Server onbekend · Soort: toString');
 assert.deepEqual(jobRowSummary(null),{title:'Taak',context:'Status onbekend · Server onbekend'});
 // Other sections keep their existing summaries.
 assert.equal(inventoryRowSummary({name:'App',action:'shell'},'containers').title,'App');
});
test('task rows show recorded queue window and honest report state from the server observation only',async()=>{
 const {jobRowSummary,jobQueueLabel,jobReportLabel,durationLabel}=await import('./model.mjs');
 const base={id:'Q'.repeat(32),host:'h',action:'shell'};
 assert.equal(jobRowSummary({...base,state:'queued',approved_at:1,queue_expires:2,queue_age_seconds:120,start_in_seconds:480,report_state:'not_requested'}).context,
  'Goedgekeurd · wacht op uitvoering · Goedgekeurd 2 min geleden, start uiterlijk binnen 8 min (bij waarneming) · Server: h · ID QQQQQQQQ');
 assert.equal(jobQueueLabel({state:'queued',queue_age_seconds:30,start_in_seconds:-5}),'Goedgekeurd <1 min geleden, starttermijn verstreken (bij waarneming)');
 assert.equal(jobQueueLabel({state:'queued',queue_age_seconds:4000,start_in_seconds:0}),'Goedgekeurd 1 u 6 min geleden, starttermijn verstreken (bij waarneming)');
 // Present but unknown is shown as unknown, never as zero; absent fields (older server) add nothing.
 assert.equal(jobQueueLabel({state:'queued',queue_age_seconds:null,start_in_seconds:null}),'Wachttijd onbekend');
 assert.equal(jobQueueLabel({state:'queued',queue_age_seconds:null,start_in_seconds:300}),'Goedkeuringstijd onbekend, start uiterlijk binnen 5 min (bij waarneming)');
 assert.equal(jobQueueLabel({state:'queued',queue_age_seconds:-3,start_in_seconds:'soon'}),'Wachttijd onbekend');
 assert.equal(jobQueueLabel({state:'queued'}),null);
 for(const state of ['pending','executing','succeeded'])assert.equal(jobQueueLabel({state,queue_age_seconds:60,start_in_seconds:60}),null,state);
 assert.equal(durationLabel(3600),'1 u');assert.equal(durationLabel(1.5),null);assert.equal(durationLabel(Number.MAX_SAFE_INTEGER+1),null);
 // Report state only for terminal rows, never a delivery claim.
 const labels=['not_requested','requested','accepted_unconfirmed','failed_or_unconfirmed','unsupported','legacy_unconfirmed'].map(report_state=>jobReportLabel({state:'succeeded',report_state}));
 assert.deepEqual(labels,['Geen chatmelding aangevraagd','Chatmelding aangevraagd, ontvangst niet bevestigd','Chatmelding door client aangenomen, ontvangst niet bevestigd','Chatmelding mislukt of onbevestigd','Chatmelding niet ondersteund door client','Oudere chatmelding, ontvangst niet bevestigd']);
 for(const l of labels){assert.doesNotMatch(l,/afgeleverd|bezorgd|ontvangen/);if(/ontvangst/.test(l))assert.match(l,/ontvangst niet bevestigd/);}
 assert.equal(jobReportLabel({state:'failed_or_unknown',report_state:null}),'Meldstatus onbekend');
 assert.equal(jobReportLabel({state:'rejected',report_state:'delivered'}),'Meldstatus onbekend');
 assert.equal(jobReportLabel({state:'expired',report_state:'toString'}),'Meldstatus onbekend');
 assert.equal(jobReportLabel({state:'succeeded'}),null);
 assert.equal(jobReportLabel({state:'queued',report_state:'accepted_unconfirmed'}),null);
 assert.equal(jobRowSummary({...base,state:'succeeded',report_state:'accepted_unconfirmed',queue_age_seconds:9}).context,
  'Uitvoering geslaagd · Chatmelding door client aangenomen, ontvangst niet bevestigd · Server: h · ID QQQQQQQQ');
});

test('specialist capacity and timing use exact observed metrics, never infer missing values',async()=>{
 const {byteLabel,romCapacity,timingMetrics,timingWindow,inventoryRowSummary}=await import('./model.mjs');
 const row={scope:'rom_share_filesystem',total_bytes:4096,used_bytes:1024,available_bytes:2048,used_pct:34};
 assert.deepEqual(romCapacity(row),{total:4096,used:1024,available:2048,percent:34,unaccounted:1024});
 assert.equal(byteLabel(0),'0 B');assert.equal(byteLabel(1024),'1 KiB');assert.equal(byteLabel(null),'Onbekend');
 assert.match(inventoryRowSummary(row,'igir_storage').context,/2 KiB beschikbaar.*34%/);
 for(const change of [{available_bytes:4096},{used_pct:101},{used_pct:null},{scope:'other'},{total_bytes:true}])assert.equal(romCapacity({...row,...change}),null);
 const timing={layer:'tool',operation:'fixture',samples:10,p50_ms:0,p95_ms:10,max_ms:11};
 assert.deepEqual(timingMetrics(timing),{samples:10,p50:0,p95:10,max:11});
 assert.match(inventoryRowSummary(timing,'performance').context,/10 metingen · p95 10 ms/);
 for(const change of [{p50_ms:null},{p50_ms:20},{samples:0},{max_ms:Infinity},{p95_ms:-1}])assert.equal(timingMetrics({...timing,...change}),null);
 const w={samples:10,capacity:2048,oldest_timestamp:100,latest_timestamp:200,dropped_this_process:0};
 assert.deepEqual(timingWindow(w),{samples:10,capacity:2048,oldest:100,latest:200,dropped:0});
 assert.equal(timingWindow({...w,oldest_timestamp:201}),null);
 assert.equal(timingWindow({...w,capacity:1}),null);
 assert.equal(timingWindow({...w,dropped_this_process:null}).dropped,null);
 assert.equal(timingWindow({samples:0,capacity:2048,oldest_timestamp:null,latest_timestamp:null,dropped_this_process:null}).samples,0);
});

test('specialist identity labels do not collapse guests, infer health or claim management',async()=>{
 const {inventoryRowSummary}=await import('./model.mjs');
 const guest={kind:'pve_guest',name:'fixture',vmid:108,cluster_slot:'1',node:'pve-one',guest_type:'qemu',state:'running',template:false,host:'fixture'};
 const a=inventoryRowSummary(guest,'topology_proxmox'),b=inventoryRowSummary({...guest,cluster_slot:'2',node:'pve-two'},'topology_proxmox');
 assert.equal(a.title,b.title);assert.notEqual(a.context,b.context);assert.match(a.context,/Clusterslot: 1.*Node: pve-one.*VM 108.*Historische hostkandidaat/);
 assert.match(inventoryRowSummary({...guest,template:true,host:null},'topology_nodes').context,/Template.*Status: running/);
 assert.match(inventoryRowSummary({kind:'pve_node',online:false},'topology_proxmox').context,/Offline gemeld/);
 assert.match(inventoryRowSummary({kind:'pve_cluster',quorate:null},'topology_proxmox').context,/Quorum onbekend.*token-zichtbare/);
 for(const [connected,label] of [[true,'Verbinding gemeld'],[false,'Niet verbonden gemeld'],[null,'Verbinding onbekend']]){
   const r=inventoryRowSummary({kind:'arcane_agent',name:'agent',connected,host:'fixture'},'topology_arcane');
   assert.ok(r.context.includes(label));assert.match(r.context,/Hostkandidaat: fixture.*Geen beheerbewijs/);
 }
 assert.match(inventoryRowSummary({from:'a',to:'b',kind:'placement',confidence:'candidate'},'topology_edges').context,/Naar: b.*Bewijskracht: candidate/);
 assert.deepEqual(inventoryRowSummary({kind:'file',path:'reports/fixture.json'},'igir_reports'),{title:'fixture.json',context:'Bestand · reports/fixture.json'});
});
test('all historical report category rows are reachable and no cross-category total is inferred',async()=>{
 const {reportGroupRows,evidenceSummary,presentationWindow,selectedObservation}=await import('./model.mjs');
 const group=Object.fromEntries(Array.from({length:97},(_,i)=>['category-'+i,i===0?0:1024*i]));
 const rows=reportGroupRows('candidate_bytes',group),seen=[];
 for(let page=0;;page++){
   const w=presentationWindow(rows,page);seen.push(...w.items.map(x=>[x.row.category,x.row.count]));
   if(w.index===w.last)break;
 }
 assert.deepEqual(Object.fromEntries(seen),group);assert.equal(seen.length,97);
 assert.deepEqual(evidenceSummary(rows[0],'igir_category'),{title:'category-0',context:'0 B (gemeld)'});
 assert.match(evidenceSummary(reportGroupRows('findings',{unknown:null})[0],'igir_category').context,/Onbekend/);
 const selection={rows,key:'same',index:0};assert.equal(selectedObservation(rows,'same',selection),0);
 assert.equal(selectedObservation([...rows].reverse(),'same',selection),null);
 assert.equal(selectedObservation(rows,'different',selection),null);
 assert.equal(selectedObservation(rows,'same',{...selection,index:97}),null);
});


test('measured outcome distribution preserves counts without interpreting returned as success',async()=>{
 const {timingOutcomes}=await import('./model.mjs');
 const row={samples:5,outcomes:{returned:2,timeout:1,raised:1,unknown:1}};
 const result=timingOutcomes(row);assert.equal(result.reduce((n,r)=>n+r.count,0),5);
 assert.match(result.find(r=>r.key==='returned').label,/geen succesbewijs/);
 assert.ok(!result.some(r=>r.key==='succeeded'));
 for(const invalid of [null,{}, {returned:4}, {returned:5,private:0}, {returned:true,timeout:4}, {returned:6,timeout:-1}, {returned:5.5}])assert.equal(timingOutcomes({...row,outcomes:invalid}),null);
 assert.equal(timingOutcomes({...row,samples:0}),null);
 assert.equal(timingOutcomes({samples:1,outcomes:{succeeded:1}})[0].label,'Als geslaagd geregistreerd');
});


const migrationSource={status:'ok',snapshot_id:id,stale:false,collection_status:'ok',rows:[{id:'host:fixture'}]};
const migrationDetail={kind:'migration_evidence',status:'ok',id:'host:fixture',snapshot_id:id,collection_status:'ok',rows:[{relationship:'direct_dependency',id:'volume:fixture'}],dependency_count:1,potential_impact_count:0,dependency_offset:0,impact_offset:0,dependency_has_more:false,impact_has_more:false,has_more:false,backup_verified:null,restore_verified:null,capacity_verified:null,downtime_verified:null,rollback_verified:null};
test('migration checklist presents observed relationships without readiness or inferred storage proof',async()=>{
 const {migrationChecklist}=await import('./model.mjs');const review=migrationChecklist(migrationDetail,migrationSource);
 const checks=Object.fromEntries(review.checks.map(c=>[c.key,c]));
 assert.equal(review.status,'observed');assert.equal(review.showRelations,true);assert.equal(review.checks.length,12);
 for(const key of ['source','dependencies','impact'])assert.equal(checks[key].state,'observed');
 for(const key of ['target','capacity','volumes','backup','restore','consistency','downtime','rollback','verification'])assert.equal(checks[key].state,'missing');
 assert.match(checks.impact.note,/0 gemeld.*geen onafhankelijkheid/);assert.match(checks.rollback.note,/geen herstelbewijs/);
 assert.equal(Object.hasOwn(review,'can_execute'),false);
});
test('migration checklist distinguishes partial, missing, stale and contradictory observations',async()=>{
 const {migrationChecklist}=await import('./model.mjs');const view=(d=migrationDetail,s=migrationSource)=>migrationChecklist(d,s);
 for(const d of [null,{...migrationDetail,status:'unavailable'}])assert.equal(view(d).status,'missing');
 for(const d of [{...migrationDetail,status:'snapshot_changed'},{...migrationDetail,status:'snapshot_stale'}]){assert.equal(view(d).status,'stale');assert.equal(view(d).showRelations,false);}
 assert.equal(view(migrationDetail,{...migrationSource,stale:true}).status,'stale');
 assert.equal(view(migrationDetail,{...migrationSource,stale:undefined}).status,'stale');
 assert.equal(view({...migrationDetail,id:undefined},{...migrationSource,rows:[{}]}).status,'conflict');
 assert.equal(view(migrationDetail,{...migrationSource,rows:[...migrationSource.rows,...migrationSource.rows]}).status,'conflict');
 assert.equal(view({...migrationDetail,snapshot_id:undefined}).status,'conflict');
 for(const d of [{...migrationDetail,id:'host:other'},{...migrationDetail,snapshot_id:'b'.repeat(64)},{...migrationDetail,dependency_count:2},{...migrationDetail,rows:[{relationship:'unknown',id:'fixture'}]},{...migrationDetail,impact_offset:25}]){assert.equal(view(d).status,'conflict');assert.equal(view(d).showRelations,false);}
 assert.equal(view({...migrationDetail,collection_status:'partial'}).status,'partial');
 assert.equal(view(migrationDetail,{...migrationSource,collection_status:'partial'}).checks.find(c=>c.key==='dependencies').state,'partial');
 for(const key of ['backup','restore','capacity','downtime','rollback']){const r=view({...migrationDetail,[key+'_verified']:true});assert.equal(r.status,'conflict');assert.equal(r.checks.find(c=>c.key===key).state,'conflict');assert.equal(r.showRelations,true);}
});
test('migration checklist keeps paginated topology partial without extra calls or mutation',async()=>{
 const {migrationChecklist}=await import('./model.mjs');const {app,session}=setup();app.ontoolresult(result);await session.start();app.callServerTool=async()=>({structuredContent:{...migrationSource,schema:1,section:'hosts',offset:0,cup:{stale:true},total:1,has_more:false}});await session.read('hosts',0,true);let calls=0;
 app.callServerTool=async arg=>{calls++;assert.equal(arg.name,'homelab_migration_evidence');return {structuredContent:{...migrationDetail,schema:1,dependency_count:26,dependency_has_more:true,has_more:true,rows:Array.from({length:25},(_,i)=>({relationship:'direct_dependency',id:'fixture-'+i}))}}};
 await session.migrationEvidence('host:fixture',true);const before=JSON.stringify(session.state());
 const r=migrationChecklist(session.state().detail,session.state().data);assert.equal(r.showRelations,true);assert.equal(r.status,'partial');assert.equal(r.checks.find(c=>c.key==='dependencies').state,'partial');assert.equal(calls,1);assert.equal(JSON.stringify(session.state()),before);
});


test('specialist presentation never presents an unavailable, stale or contradictory page as empty success',async()=>{
 const {specialistPresentation}=await import('./model.mjs');const rows=[{operation:'fixture'}],page={section:'performance',status:'ok',offset:0,rows,has_more:false};
 const r=specialistPresentation(page);assert.equal(r.state,'observed');assert.equal(r.rows,rows);assert.equal(r.paginate,true);
 assert.equal(specialistPresentation({...page,rows:[]}).state,'empty');assert.equal(specialistPresentation({...page,rows:[]}).paginate,false);
 const later=specialistPresentation({...page,offset:25,rows:[]});assert.equal(later.state,'empty');assert.equal(later.paginate,true);assert.match(later.note,/veranderd/);
 for(const [patch,state] of [[{status:'unavailable'},'unavailable'],[{stale:true},'stale'],[{rows:[],has_more:true},'inconsistent'],[{offset:1},'inconsistent'],[{rows:[null]},'inconsistent'],[{has_more:null},'inconsistent'],[{section:'igir_storage',rows:[]},'inconsistent']]){
   const x=specialistPresentation({...page,...patch});assert.equal(x.state,state);assert.deepEqual(x.rows,[]);assert.equal(x.paginate,false);
 }
 assert.equal(specialistPresentation({...page,section:'igir_storage'}).paginate,false);
 for(const phase of ['closed','cancelled','unavailable'])assert.equal(specialistPresentation(page,phase).state,'retained');
 assert.equal(specialistPresentation(page,'ready',true).state,'retained');
 assert.equal(specialistPresentation({...page,stale:true},'ready',true).state,'stale');
});
test('keyboard focus intent is scoped to same row, page and observation',async()=>{
 const {selectionFocus}=await import('./model.mjs');const rows=[{id:'one'},{id:'two'}],request={type:'detail',rows,key:'page',index:1};
 assert.equal(selectionFocus(request,rows,'page',1),'detail');assert.equal(selectionFocus(request,rows,'page',0),null);assert.equal(selectionFocus(request,rows,'page',null),null);
 const back={...request,type:'row'};assert.equal(selectionFocus(back,rows,'page',null),'row');assert.equal(selectionFocus(back,rows,'page',1),null);
 assert.equal(selectionFocus(back,[...rows],'page',null),null);assert.equal(selectionFocus(back,rows,'other',null),null);assert.equal(selectionFocus({...back,index:2},rows,'page',null),null);
});

test('read-only specialist replacement invalidates detail selection and rejects mismatched responses',async()=>{
 const {specialistPresentation,selectedObservation}=await import('./model.mjs');
 const {app,session}=setup();app.ontoolresult(result);await session.start();
 const fixture={schema:1,section:'performance',offset:0,status:'ok',rows:[{operation:'old'}],has_more:false};
 let calls=[];app.sendMessage=()=>{throw Error('Read-only test must not send a message')};
 app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:fixture}};
 await session.specialistRead('performance',0,true);
 const old=session.state().specialist,selection={rows:old.rows,key:'performance',index:0};
 assert.equal(selectedObservation(old.rows,'performance',selection),0);
 let finish;app.callServerTool=arg=>{calls.push(arg);return new Promise(r=>finish=r)};
 const pending=session.specialistRead('performance',0,true);
 assert.equal(specialistPresentation(session.state().specialist,session.state().phase,session.state().busy).state,'retained');
 await session.specialistRead('igir_storage',0,true);assert.equal(calls.length,2);
 finish({structuredContent:{...fixture,rows:[{operation:'new'}]}});await pending;
 const next=session.state().specialist;assert.equal(next.rows[0].operation,'new');
 assert.equal(selectedObservation(next.rows,'performance',selection),null);
 for(const patch of [{section:'igir_reports'},{offset:25},{filter:'active'}]){
   app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:{...fixture,...patch}}};
   await session.specialistRead('performance',0,true);
   const view=specialistPresentation(session.state().specialist);
   assert.equal(view.state,'unavailable');assert.deepEqual(view.rows,[]);assert.equal(view.paginate,false);
 }
 assert.equal(calls.length,5);
 assert.ok(calls.every(c=>c.name==='homelab_specialist_page'));
});
test('late specialist response after host closure never becomes a current observation',async()=>{
 const {specialistPresentation}=await import('./model.mjs');const {app,session,states}=setup();await session.start();
 const fixture={schema:1,section:'performance',offset:0,status:'ok',rows:[{operation:'original'}],has_more:false};
 let calls=0;app.callServerTool=async()=>{calls++;return {structuredContent:fixture}};
 await session.specialistRead('performance',0,true);
 let finish;app.callServerTool=()=>{calls++;return new Promise(r=>finish=r)};
 const pending=session.specialistRead('performance',0,true);app.ontoolcancelled();const n=states.length;
 finish({structuredContent:{...fixture,rows:[{operation:'late'}]}});await pending;
 assert.equal(states.length,n);assert.equal(session.state().phase,'cancelled');
 const view=specialistPresentation(session.state().specialist,session.state().phase,session.state().busy);
 assert.equal(view.state,'retained');assert.equal(view.rows[0].operation,'original');
 await session.specialistRead('performance',0,true);assert.equal(calls,2);
});

test('scheduler overview is global, distinguishes unknown capacity and rejects invalid evidence',()=>{
 const page={section:'jobs',status:'ok',coverage:'live_ledger_not_immutable_snapshot',observed_at:123,scheduler:{coverage:'ledger_and_config_not_worker_liveness',active_count:3,queued_count:0,pending_count:2,worker_capacity:2}};
 assert.deepEqual(jobSchedulerSummary(page),{active:3,queued:0,pending:2,capacity:2,observedAt:123});
 assert.equal(jobSchedulerSummary({...page,scheduler:{...page.scheduler,worker_capacity:null}}).capacity,null);
 for(const field of ['active_count','queued_count','pending_count'])for(const v of [-1,1.5,null,'0'])assert.equal(jobSchedulerSummary({...page,scheduler:{...page.scheduler,[field]:v}}),null);
 for(const v of [0,-1,'2',undefined])assert.equal(jobSchedulerSummary({...page,scheduler:{...page.scheduler,worker_capacity:v}}),null);
 assert.equal(jobSchedulerSummary({...page,stale:true}),null);
 assert.equal(jobSchedulerSummary({...page,status:'error'}),null);
 assert.equal(jobSchedulerSummary({...page,scheduler:undefined}),null);
});

test('inventory recovery only for unconfirmed inventory and never while busy or in a specialist view',()=>{
  const changed={schema:1,section:'hosts',offset:0,status:'snapshot_changed'};
  for(const s of [null,{},{phase:'ready',data:null},{phase:'ready',data:result.structuredContent},{phase:'ready',busy:true,data:changed},{phase:'connecting',data:changed},{phase:'closed',data:changed},{phase:'ready',data:changed,specialist:{status:'unavailable'}},{phase:'ready',data:{...changed,status:'snapshot_stale'}},{phase:'ready',data:[changed]}])assert.equal(inventoryRecovery(s),null);
  const r=inventoryRecovery({phase:'ready',entry:'summary',data:changed});
  assert.equal(r.status,'snapshot_changed');assert.equal(r.label,'Herlaad opgeslagen overzicht');assert.match(r.message,/niet meer als actueel/);assert.match(r.note,/niets opnieuw verzameld of uitgevoerd/);
  assert.equal(inventoryRecovery({phase:'ready',entry:'services',data:{...changed,status:'unavailable'}}).label,'Herlaad opgeslagen services');
  assert.equal(inventoryRecovery({phase:'ready',entry:'bogus',data:changed}).label,'Herlaad opgeslagen overzicht');
});
test('changed snapshot discards earlier rows and recovers only through the stored entry reload',async()=>{
  const {app,session}=setup();app.ontoolresult(result);await session.start();
  let calls=[];const page={structuredContent:{schema:1,section:'hosts',offset:0,status:'ok',snapshot_id:id,stale:false,cup:{stale:true},rows:[{host:'old-row'}],total:1,has_more:false}};
  app.callServerTool=async arg=>{calls.push(arg);return page};await session.read('hosts',0,true);
  assert.equal(session.state().data.rows[0].host,'old-row');
  app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:{schema:1,section:'hosts',offset:25,status:'snapshot_changed'}}};
  await session.read('hosts',25,true);
  const s=session.state();assert.equal(s.data.status,'snapshot_changed');assert.equal(s.data.rows,undefined);assert.equal(s.data.counts,undefined);
  assert.equal(inventoryRecovery(s).status,'snapshot_changed');
  // Without a confirmed snapshot no further page navigation can read.
  await session.read('hosts',0,true);assert.equal(calls.length,2);
  const fresh='c'.repeat(64);app.callServerTool=async arg=>{calls.push(arg);return {structuredContent:{...result.structuredContent,snapshot_id:fresh}}};
  await session.read('summary',0,true,true);
  assert.deepEqual(calls.at(-1),{name:'homelab_center_page',arguments:{section:'summary',offset:0,snapshot_id:null}});
  assert.equal(calls.filter(c=>c.name!=='homelab_center_page').length,0);
  assert.equal(session.state().data.snapshot_id,fresh);assert.equal(inventoryRecovery(session.state()),null);
});
test('a page from a different snapshot is never shown as current',async()=>{
  const {app,session}=setup();app.ontoolresult(result);await session.start();
  app.callServerTool=async()=>({structuredContent:{schema:1,section:'hosts',offset:0,status:'ok',snapshot_id:'d'.repeat(64),stale:false,cup:{stale:false},rows:[{host:'newer-snapshot-row'}],total:1,has_more:false}});
  await session.read('hosts',0,true);
  const s=session.state();assert.equal(s.data.status,'unavailable');assert.equal(JSON.stringify(s).includes('newer-snapshot-row'),false);
  assert.equal(inventoryRecovery(s).status,'unavailable');
});
test('malformed initial result is unavailable and offers only the stored reload',async()=>{
  const {app,session,calls}=setup();app.ontoolresult({structuredContent:{schema:1,section:'summary',offset:0,status:'ok'}});await session.start();
  assert.equal(session.state().data.status,'unavailable');assert.equal(inventoryRecovery(session.state()).label,'Herlaad opgeslagen overzicht');assert.equal(calls.length,0);
});

test('CUP update detail compares only stored evidence and never claims current, healthy, arch or release data',()=>{
  const D1='sha256:'+'1'.repeat(64),D2='sha256:'+'2'.repeat(64),fresh={stale:false,age_seconds:120,scan_mode:'stored',last_updated:'2026-12-15T10:00:00Z'};
  const v=cupUpdateDetail({image:'app:1',host:'lab',type:'version',status:'update_available',historical_only:false,in_use:true,current_version:'1.2.0',new_version:'1.3.0',version_update_type:'minor'},fresh);
  assert.equal(v.status.tone,'update');assert.deepEqual(v.running.values,['1.2.0']);assert.deepEqual(v.available.values,['1.3.0']);
  assert.equal(v.updateType,'Minor-versie');assert.equal(v.freshness.text,'2 min oud');assert.equal(v.freshness.stale,false);
  assert.deepEqual(v.unavailable,['Architectuur','Release notes']);assert.match(v.note,/geen afgeleide tag, architectuur of release notes/);
  assert.match(v.inUse,/in gebruik/);
  // new_tag fallback only when CUP did not report new_version; missing current stays explicit.
  const t=cupUpdateDetail({type:'version',status:'update_available',historical_only:false,new_tag:'2.0'},fresh);
  assert.deepEqual(t.running.values,[]);assert.equal(t.running.missing,'Niet door CUP gemeld');assert.deepEqual(t.available.values,['2.0']);assert.equal(t.inUse,'Gebruik onbekend');
  assert.equal(cupUpdateDetail({type:'version',historical_only:false,status:'update_available',version_update_type:'huge'},fresh).updateType,null);
  // Digest rows: local versus registry digests, conflict when registry digest is already local.
  const d=cupUpdateDetail({type:'digest',status:'update_available',historical_only:false,local_digests:[D1],remote_digest:D2},fresh);
  assert.equal(d.match,'different');assert.equal(d.running.mono,true);assert.deepEqual(d.available.values,[D2]);assert.match(d.status.text,/digestwijziging/);
  assert.equal(cupUpdateDetail({type:'digest',status:'update_available',historical_only:false,local_digests:[D2],remote_digest:D2},fresh).status.tone,'conflict');
  const bad=cupUpdateDetail({type:'digest',status:'update_available',historical_only:false,local_digests:['sha256:x'],remote_digest:'abc'},fresh);
  assert.deepEqual(bad.running.values,[]);assert.deepEqual(bad.available.values,[]);assert.equal(bad.match,null);
  // Historical/stale: values remain visible as last reported, never as a current update.
  for(const [row,cup] of [[{type:'version',status:'update_available',historical_only:true,current_version:'1'},fresh],[{type:'version',status:'update_available',historical_only:false,current_version:'1'},{...fresh,stale:true}],[{type:'version',status:'update_available',current_version:'1'},fresh],[{type:'version',status:'update_available',historical_only:false,current_version:'1'},null]]){
    const h=cupUpdateDetail(row,cup);assert.equal(h.status.tone,'historical');assert.match(h.running.label,/laatst gemeld/);assert.deepEqual(h.running.values,['1']);assert.match(h.freshness.text,/^Niet actueel/);
  }
  assert.equal(cupUpdateDetail({type:'version',status:'update_available',historical_only:false},{stale:false,age_seconds:-1}).freshness.text,'Leeftijd onbekend');
  const u=cupUpdateDetail({type:'other',status:'update_available',historical_only:false},fresh);assert.equal(u.status.tone,'unknown');assert.match(u.running.missing,/geen vergelijking/);
  assert.equal(cupUpdateDetail({type:'version',status:'unknown',historical_only:false},fresh).status.tone,'unknown');
  assert.equal(cupUpdateDetail(null,fresh),null);assert.equal(cupUpdateDetail([],fresh),null);
  assert.equal(v.running.label,'Draaiende versie (door CUP gemeld)');
  const all=JSON.stringify([v,t,d,bad,u].map(({note,...x})=>x));assert.doesNotMatch(all,/gezond|healthy|up.to.date|actueel bijgewerkt|0 updates/i);
});
test('runtime rows show cached CUP evidence without inventing status',async()=>{
 const {runtimeCupLabel,runtimeCupNote,evidenceSummary}=await import('./model.mjs');
 const digest='sha256:'+'a'.repeat(64);
 assert.equal(runtimeCupLabel({cup_status:'up_to_date'}),'CUP: actueel');
 assert.equal(runtimeCupLabel({cup_status:'not_monitored'}),'CUP: niet gemonitord');
 assert.equal(runtimeCupLabel({}),null);
 assert.equal(runtimeCupLabel({cup_status:'bogus'}),null);
 assert.equal(runtimeCupLabel({cup_status:'update_available',cup_update_type:'version',cup_current_version:'1.2.0',cup_new_version:'1.3.0'}),'CUP: update 1.2.0 → 1.3.0');
 assert.equal(runtimeCupLabel({cup_status:'update_available',cup_update_type:'digest',cup_remote_digest:digest}),'CUP: digest-update (sha256:aaaaaaaaaaaa…)');
 assert.equal(runtimeCupLabel({cup_status:'update_available',cup_update_type:'digest',cup_remote_digest:'evil'}),'CUP: digest-update');
 assert.match(evidenceSummary({name:'app',state:'running',health:'healthy',tag:'x:1',cup_status:'up_to_date'},'runtime').context,/x:1 · CUP: actueel/);
 assert.match(runtimeCupNote({status:'ok',last_updated:'2026-12-17T05:01:15Z'}),/2026-12-17T05:01:15Z.*zonder nieuwe scan/);
 assert.equal(runtimeCupNote({status:'not_read'}),null);
});
