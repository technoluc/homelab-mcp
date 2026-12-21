// Widget callbacks reuse existing read-only inventory and specialist adapters.
export const SECTIONS = Object.freeze({summary:'Overzicht',hosts:'Hosts',containers:'Containers',services:'Services',cup_updates:'CUP-updates',warnings:'Meldingen',topology_nodes:'Topologie',topology_edges:'Relaties',topology_proxmox:'Proxmox',topology_arcane:'Arcane'});
export const PAGE_SIZE = 25;
export const DEPLOYMENT_PAGE_SIZE = 5;
// Presentation only: an incomplete collection must never masquerade as an empty inventory.
export function countMetric(data, key) {
  const count=data?.counts?.[key];
  if(!Number.isSafeInteger(count)||count<0)return {value:'—',hint:'Niet gemeten',kind:'unknown'};
  if(key==='hosts')return {value:String(count),hint:'Geconfigureerd',kind:'known'};
  if(key==='cup_rows'&&data?.cup?.stale!==false)return {value:'—',hint:'CUP niet actueel',kind:'unknown'};
  if(data?.collection_status!=='ok')return count===0
    ? {value:'—',hint:'Niet bevestigd',kind:'unknown'}
    : {value:String(count),hint:'Waargenomen · onvolledig',kind:'partial'};
  return {value:String(count),hint:data?.stale?'Verouderde telling':'Waargenomen',kind:data?.stale?'partial':'known'};
}

// Only an actual finite percentage in the contract range can draw a meter.
export function percentMetric(value) {
  return typeof value==='number'&&Number.isFinite(value)&&value>=0&&value<=100
    ? {value, text:new Intl.NumberFormat('nl-NL',{maximumFractionDigits:1}).format(value)+'%'}
    : {value:null,text:'—'};
}
export const SPECIALISTS=Object.freeze({jobs:'Taken',performance:'Prestaties',igir_reports:'Igir-rapporten',igir_storage:'ROM-opslag'});
// Presentation windows do not change the server cursor, query or inventory count.
export const COMPACT_PAGE_SIZE=6;
export const NAV_GROUPS=Object.freeze([
  {label:'Overzicht',sections:['summary']},
  {label:'Infra',sections:['hosts','containers','topology_nodes','topology_edges','topology_proxmox','topology_arcane']},
  {label:'Services',sections:['services','cup_updates','warnings']},
  {label:'Taken',sections:['jobs']},
  {label:'Meer',sections:['performance','igir_reports','igir_storage']}
]);
export function presentationWindow(rows,page){
  const last=Math.max(0,Math.ceil(rows.length/COMPACT_PAGE_SIZE)-1);
  const index=Math.max(0,Math.min(last,Number.isSafeInteger(page)?page:0));
  const start=index*COMPACT_PAGE_SIZE;
  return {index,last,start,end:Math.min(start+COMPACT_PAGE_SIZE,rows.length),items:rows.slice(start,start+COMPACT_PAGE_SIZE).map((row,i)=>({row,index:start+i}))};
}
// Detail windows are entirely local. A replacement observation resets selection
// even when it happens to contain the same IDs in a different order.
export function evidenceWindow(rows,state){
  const same=state?.rows===rows;
  const window=presentationWindow(rows,same?state.page:0);
  const selected=same&&Number.isSafeInteger(state.selected)&&state.selected>=window.start&&state.selected<window.end?state.selected:null;
  return {...window,selected};
}
// A replaced observation cannot silently move an open detail to another row.
export function selectedObservation(rows,key,selection){
  return selection?.rows===rows&&selection.key===key&&Number.isSafeInteger(selection.index)&&selection.index>=0&&selection.index<rows.length?selection.index:null;
}
// Preserve the original array identity for local selection, never show data
// from an unavailable or inconsistent page as if it were a successful read.
const EMPTY_OBSERVATIONS=Object.freeze([]);
export function jobSchedulerSummary(page){
  if(page?.section!=='jobs'||page.status!=='ok'||page.stale===true||page.coverage!=='live_ledger_not_immutable_snapshot'||!Number.isSafeInteger(page.observed_at)||page.observed_at<0)return null;
  const s=page.scheduler;
  if(s?.coverage!=='ledger_and_config_not_worker_liveness')return null;
  const {active_count:active,queued_count:queued,pending_count:pending,worker_capacity:capacity}=s;
  if(![active,queued,pending].every(n=>Number.isSafeInteger(n)&&n>=0)||!(capacity===null||Number.isSafeInteger(capacity)&&capacity>=1))return null;
  return {active,queued,pending,capacity,observedAt:page.observed_at};
}
// Readable ledger rows: wording matches the original approval card. A known
// label never upgrades a state; an unknown kind stays visible as such.
const JOB_ACTIONS=Object.freeze({shell:'Shell-opdracht',start:'Container starten',stop:'Container stoppen',restart:'Container herstarten',coolify_update:'Coolify-stack bijwerken',coolify_batch_update:'Meerdere Coolify-stacks bijwerken',coolify_provision:'Coolify-service inrichten',coolify_app_lifecycle:'Coolify-applicatiebeheer',proxmox_power:'Proxmox-gast aan/uit zetten',proxmox_vm_create:'Ubuntu-VM aanmaken',file_upload:'Bestand uploaden',file_download:'Bestand exporteren',file_page:'Tijdelijke bestandsoverdracht',routine_volume_backup:'Routine: volumeback-up',routine_backup_verify:'Routine: back-upverificatie',routine_restore_test:'Routine: hersteltest (scratch)',routine_image_test:'Routine: imagetest'});
const JOB_STATES=Object.freeze({pending:'Wacht op jouw goedkeuring',queued:'Goedgekeurd · wacht op uitvoering',executing:'Bezig met uitvoeren',succeeded:'Uitvoering geslaagd',failed_or_unknown:'Mislukt of resultaat onzeker',rejected:'Afgewezen · niet uitgevoerd',expired:'Verlopen · niet uitgevoerd'});
export function jobRowSummary(row){
  const action=shown(row?.action),known=action!==null&&Object.hasOwn(JOB_ACTIONS,action);
  const id=typeof row?.id==='string'&&/^[A-Za-z0-9_-]{32}$/.test(row.id)?row.id:null;
  const state=typeof row?.state==='string'&&Object.hasOwn(JOB_STATES,row.state)?JOB_STATES[row.state]:'Status onbekend';
  const context=[state,jobQueueLabel(row),jobReportLabel(row),shown(row?.host)!==null?'Server: '+row.host:'Server onbekend',!known&&action!==null?'Soort: '+action:null,id?'ID '+id.slice(0,8):null].filter(Boolean).join(' · ');
  return {title:known?JOB_ACTIONS[action]:action!==null?'Overige taak':'Taak',context};
}
// Server-side durations at the observation moment; never a local clock or timer.
// Absent fields (older server) add nothing; present-but-null means unknown, never 0.
export function durationLabel(seconds){
  if(!Number.isSafeInteger(seconds)||seconds<0)return null;
  if(seconds<60)return '<1 min';
  const minutes=Math.floor(seconds/60);
  return minutes<60?minutes+' min':Math.floor(minutes/60)+' u'+(minutes%60?' '+minutes%60+' min':'');
}
export function jobQueueLabel(row){
  if(row?.state!=='queued'||!record(row)||!Object.hasOwn(row,'queue_age_seconds')&&!Object.hasOwn(row,'start_in_seconds'))return null;
  const age=durationLabel(row.queue_age_seconds),left=row.start_in_seconds;
  const start=Number.isSafeInteger(left)?(left>0?'start uiterlijk binnen '+durationLabel(left):'starttermijn verstreken'):null;
  if(age===null&&start===null)return 'Wachttijd onbekend';
  return [age!==null?'Goedgekeurd '+age+' geleden':'Goedkeuringstijd onbekend',start??'starttermijn onbekend'].join(', ')+' (bij waarneming)';
}
const REPORT_LABELS=Object.freeze({not_requested:'Geen chatmelding aangevraagd',requested:'Chatmelding aangevraagd, ontvangst niet bevestigd',accepted_unconfirmed:'Chatmelding door client aangenomen, ontvangst niet bevestigd',failed_or_unconfirmed:'Chatmelding mislukt of onbevestigd',unsupported:'Chatmelding niet ondersteund door client',legacy_unconfirmed:'Oudere chatmelding, ontvangst niet bevestigd'});
export function jobReportLabel(row){
  if(!['succeeded','failed_or_unknown','rejected','expired'].includes(row?.state)||!record(row)||!Object.hasOwn(row,'report_state'))return null;
  return typeof row.report_state==='string'&&Object.hasOwn(REPORT_LABELS,row.report_state)?REPORT_LABELS[row.report_state]:'Meldstatus onbekend';
}
export function specialistPresentation(page,phase='ready',busy=false){
  const invalid=(state,note)=>({state,note,rows:EMPTY_OBSERVATIONS,paginate:false});
  if(!record(page)||page.status!=='ok')return invalid('unavailable','Bron niet bevestigd; geen lege inventaris afleiden.');
  if(page.stale===true)return invalid('stale','Bron meldt verouderde gegevens; geen actuele observatie.');
  if(!validOffset(page.offset)||!Array.isArray(page.rows)||page.rows.length>PAGE_SIZE||!page.rows.every(record)||typeof page.has_more!=='boolean'||(!page.rows.length&&page.has_more)||page.section==='igir_storage'&&(page.offset!==0||page.has_more||page.rows.length!==1))return invalid('inconsistent','Onverenigbare bronvelden; deze pagina wordt niet als waarneming getoond.');
  const retained=phase!=='ready'||busy;
  const note=retained?'Laatste ontvangen observatie; nieuwe gegevens of verbinding niet bevestigd.':page.rows.length?'Afzonderlijke begrensde observatie; geen volledige historie.':page.offset?'Geen regels op deze pagina; de bronlijst kan zijn veranderd.':'Geen regels in deze begrensde observatie; geen bewijs van een lege bron.';
  return {state:retained?'retained':page.rows.length?'observed':'empty',note,rows:page.rows,paginate:page.section!=='igir_storage'&&(page.rows.length>0||page.offset>0)};
}
// Focus only a locally requested row in the same received observation.
export function selectionFocus(request,rows,key,selected){
  const index=selectedObservation(rows,key,request);
  if(index===null)return null;
  if(request.type==='detail'&&selected===index)return 'detail';
  if(request.type==='row'&&selected===null)return 'row';
  return null;
}
// CUP evidence per runtime container (cached scan, never mutation authority).
const RUNTIME_CUP={up_to_date:'CUP: actueel',not_monitored:'CUP: niet gemonitord',unknown:'CUP: onbekend'};
export function runtimeCupLabel(row){
  const status=row?.cup_status;
  if(typeof status!=='string')return null;
  if(status!=='update_available')return RUNTIME_CUP[status]??null;
  const target=shown(row.cup_new_version)??shown(row.cup_new_tag);
  if(row.cup_update_type==='version')return 'CUP: update '+(shown(row.cup_current_version)??'?')+' → '+(target??'?');
  const remote=typeof row.cup_remote_digest==='string'&&CUP_DIGEST.test(row.cup_remote_digest)?row.cup_remote_digest.slice(0,19)+'…':null;
  return 'CUP: digest-update'+(remote?' ('+remote+')':'');
}
export function runtimeCupNote(cup){
  if(!cup||typeof cup!=='object')return null;
  if(cup.status==='ok')return 'CUP-bewijs uit de laatste CUP-scan ('+(shown(cup.last_updated)??'tijd onbekend')+', zonder nieuwe scan).';
  if(cup.status==='unavailable')return 'CUP-bewijs niet beschikbaar.';
  return null;
}
const shown=v=>typeof v==='string'&&v.trim()?v:typeof v==='number'&&Number.isFinite(v)?String(v):null;
export function evidenceSummary(row,kind,index=0){
  const first=(...values)=>values.map(shown).find(v=>v!==null);
  const parts=(...values)=>values.map(shown).filter(v=>v!==null).join(' · ');
  if(kind==='runtime')return {title:first(row.name,row.id)??'Container '+(index+1),context:parts('Status: '+(shown(row.state)??'onbekend'),'Health: '+(shown(row.health)??'onbekend'),row.tag,runtimeCupLabel(row))};
  if(kind==='deployments')return {title:first(row.deployment_uuid)??'Deployment '+(index+1),context:parts('Status: '+(shown(row.deployment_state)??'onbekend'),row.created_at)};
  if(kind==='configuration')return row.environment_key!==undefined?{title:first(row.environment_key)??'Variabelenaam onbekend',context:'Goedgekeurde sleutelnaam; geen waarde'}:{title:'Configuratiemetadata',context:parts('Goedgekeurde sleutels: '+(shown(row.approved_env_key_count)??'onbekend'),row.approved_env_matches===true?'Metadata komt overeen':row.approved_env_matches===false?'Metadata wijkt af':'Vergelijking onbekend')};
  if(kind==='migration_evidence')return {title:first(row.id)??'Onbekend object',context:parts(row.relationship==='direct_dependency'?'Directe afhankelijkheid':row.relationship==='potential_downstream_impact'?'Mogelijke vervolgimpact':'Relatie onbekend',row.kind,row.confidence)};
  if(kind==='igir_category')return {title:first(row.category)??'Categorie onbekend',context:row.unit==='bytes'?byteLabel(row.count)+' (gemeld)':(nonnegativeInt(row.count)?String(row.count):'Onbekend')+' (gemeld)'};
  if(kind==='routes')return {title:first(row.component)??'Component '+(index+1),context:Array.isArray(row.domains)?row.domains.length+' opgeslagen HTTPS-routes':'Routes niet bevestigd'};
  if(row.output_run!==undefined)return {title:'Uitvoercapture '+(index+1),context:parts(row.output_state,shown(row.output_bytes)!==null?row.output_bytes+' bytes':null)};
  return {title:first(row.name,row.service_uuid,row.uuid,row.archive,row.host,row.state,row.phase,row.mode,row.id)??'Bewijsregel '+(index+1),context:parts(row.state,row.stage,row.outcome,row.health)};
}
const nonnegativeInt=v=>Number.isSafeInteger(v)&&v>=0;
export function byteLabel(bytes){
  if(!nonnegativeInt(bytes))return 'Onbekend';
  const units=['B','KiB','MiB','GiB','TiB','PiB'];let value=bytes,index=0;
  while(value>=1024&&index<units.length-1){value/=1024;index++}
  return new Intl.NumberFormat('nl-NL',{maximumFractionDigits:1}).format(value)+' '+units[index];
}
export function romCapacity(row){
  const {scope,total_bytes:total,used_bytes:used,available_bytes:available,used_pct:percent}=row??{};
  if(scope!=='rom_share_filesystem'||![total,used,available,percent].every(nonnegativeInt)||total===0||used+available>total||percent>100)return null;
  return {total,used,available,percent,unaccounted:total-used-available};
}
export function timingMetrics(row){
  const {samples,p50_ms:p50,p95_ms:p95,max_ms:max}=row??{};
  if(!nonnegativeInt(samples)||samples===0||![p50,p95,max].every(nonnegativeInt)||p50>p95||p95>max)return null;
  return {samples,p50,p95,max};
}
const timingOutcomeLabels=Object.freeze({returned:'Teruggekeerd (geen succesbewijs)',succeeded:'Als geslaagd geregistreerd',raised:'Fout opgeworpen',partial:'Onvolledig',timeout:'Timeout',failed:'Mislukt',busy:'Bezet',unknown:'Onbekend'});
export function timingOutcomes(row){
  const {samples,outcomes}=row??{};
  if(!nonnegativeInt(samples)||samples===0||!record(outcomes))return null;
  const keys=Object.keys(outcomes);
  if(!keys.length||keys.some(k=>!Object.hasOwn(timingOutcomeLabels,k)||!nonnegativeInt(outcomes[k])||outcomes[k]>samples)||keys.reduce((sum,k)=>sum+outcomes[k],0)!==samples)return null;
  return Object.keys(timingOutcomeLabels).filter(k=>Object.hasOwn(outcomes,k)).map(k=>({key:k,label:timingOutcomeLabels[k],count:outcomes[k]}));
}
export function timingWindow(raw){
  if(!record(raw))return null;
  const {samples,capacity,oldest_timestamp:oldest,latest_timestamp:latest,dropped_this_process:dropped}=raw;
  if(!nonnegativeInt(samples)||!nonnegativeInt(capacity)||samples>capacity||
     (samples===0?(oldest!==null||latest!==null):(!nonnegativeInt(oldest)||!nonnegativeInt(latest)||oldest>latest))||
     !(dropped===null||nonnegativeInt(dropped)))return null;
  return {samples,capacity,oldest,latest,dropped};
}
// Counts within a report group can overlap. Keep every individual value and unit;
// never derive a library-wide sum or physical reclaimable bytes.
export function reportGroupRows(kind,group){
  if(!record(group))return [];
  const unit=['logical_bytes','candidate_bytes'].includes(kind)?'bytes':'count';
  return Object.entries(group).map(([category,count])=>({category,count:nonnegativeInt(count)?count:null,unit}));
}
export function inventoryRowSummary(row,section){
  const first=(...values)=>values.map(shown).find(v=>v!==null);
  const parts=(...values)=>[...new Set(values.map(shown).filter(v=>v!==null))].join(' · ');
  if(section==='topology_proxmox'||section==='topology_nodes'){
    const kind=row.kind;
    if(kind==='pve_guest')return {title:first(row.name,row.id)??'Gast onbekend',context:parts('Clusterslot: '+(first(row.cluster_slot)??'onbekend'),'Node: '+(first(row.node)??'onbekend'),(row.guest_type==='qemu'?'VM':row.guest_type==='lxc'?'LXC':'Gast')+' '+(first(row.vmid)??'onbekend'),row.template===true?'Template':row.template===false?'Geen template':'Template onbekend','Status: '+(first(row.state)??'onbekend'),row.host?'Historische hostkandidaat: '+row.host:null)};
    if(kind==='pve_node')return {title:first(row.name,row.id)??'Node onbekend',context:parts('Clusterslot: '+(first(row.cluster_slot)??'onbekend'),row.online===true?'Online gemeld':row.online===false?'Offline gemeld':'Online-status onbekend')};
    if(kind==='pve_cluster')return {title:first(row.name,row.id)??'Cluster onbekend',context:parts(row.id,row.quorate===true?'Quorum gemeld':row.quorate===false?'Geen quorum gemeld':'Quorum onbekend','Alleen token-zichtbare gegevens')};
  }
  if(section==='topology_arcane'||section==='topology_nodes'){
    if(row.kind==='arcane_agent')return {title:first(row.name,row.id)??'Agent onbekend',context:parts(row.connected===true?'Verbinding gemeld':row.connected===false?'Niet verbonden gemeld':'Verbinding onbekend',row.hostname,row.host?'Hostkandidaat: '+row.host:null,'Geen beheerbewijs')};
    if(row.kind==='arcane_project_reference')return {title:first(row.name,row.id)??'Project onbekend',context:parts('Projectreferentie',row.host?'Hostkandidaat: '+row.host:null,'Geen beheerbewijs')};
  }
  if(section==='topology_edges')return {title:first(row.from)??'Bron onbekend',context:parts('Naar: '+(first(row.to)??'onbekend'),row.kind,'Bewijskracht: '+(first(row.confidence)??'onbekend'))};
  if(section==='igir_reports'){
    const path=first(row.path);
    return {title:path?.split('/').at(-1)??'Rapportpad onbekend',context:parts(row.kind==='directory'?'Map':row.kind==='file'?'Bestand':'Type onbekend',path)};
  }
  if(section==='performance'){
    const m=timingMetrics(row);
    return {title:first(row.operation)??'Operatie onbekend',context:parts(row.layer,m?`${m.samples} metingen · p95 ${m.p95} ms`:'Timing niet bevestigd')};
  }
  if(section==='igir_storage'){
    const m=romCapacity(row);
    return {title:'ROM-share bestandssysteem',context:m?`${byteLabel(m.available)} beschikbaar · ${m.percent}% gebruikt (bron)`:'Capaciteit niet bevestigd'};
  }
  if(section==='cup_updates'){
    const historic=row.historical_only!==false;
    const status=historic?'Historische CUP-observatie':row.status==='update_available'?'CUP meldt update':'CUP-status onbekend';
    const version=row.type==='version'?((shown(row.current_version)??'onbekend')+' → '+(first(row.new_version,row.new_tag)??'onbekend')):row.type==='digest'?'Digestwijziging gemeld':null;
    return {title:first(row.image)??'Image onbekend',context:parts(row.host,status,version)};
  }
  if(section==='hosts')return {title:first(row.host,row.hostname,row.id)??'Host onbekend',context:parts(row.role,'Docker: '+(shown(row.docker_status)??'onbekend'),'Mounts: '+(shown(row.mount_status)??'onbekend'))};
  if(section==='jobs')return jobRowSummary(row);
  const title=first(row.name,row.host,row.path,row.operation,row.vmid,row.from,row.id)??'Observatie';
  const context=parts(row.role,row.state??row.status??row.health??row.docker_status,row.host!==title?row.host:null,row.kind??row.type,row.to,section==='services'?serviceObservationLabel(row):null);
  return {title,context};
}
const comparisonFields=['raw_compose','generated_compose','environment_metadata','placement','component_inventory','route_configuration','database_exposure','service_name'];
export function configurationComparisonValid(c){
  if(!record(c)||c.rollback_verified!==false||!record(c.fields))return false;
  if(['no_verified_history','unavailable'].includes(c.status))return c.baseline_action_id===null&&c.previous_action_id===null&&!Object.keys(c.fields).length;
  const id=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{32}$/.test(v);
  return ['match','changed'].includes(c.status)&&id(c.baseline_action_id)&&(c.previous_action_id===null||id(c.previous_action_id)&&c.previous_action_id!==c.baseline_action_id)&&Object.keys(c.fields).length===comparisonFields.length&&comparisonFields.every(k=>['match','changed'].includes(c.fields[k]))&&(c.status==='changed')===comparisonFields.some(k=>k!=='generated_compose'&&c.fields[k]==='changed');
}
export function serviceObservationLabel(row){
  const valid=n=>Number.isSafeInteger(n)&&n>=0;
  const {runtime_containers:c,runtime_running:r,cup_updates_observed:u,cup_pairs_observed:p,cup_unknown_observed:k}=row;
  const runtime=valid(c)&&valid(r)&&r<=c?`${r}/${c} containers actief (gemeten)`:null;
  const cup=valid(u)&&valid(p)&&valid(k)&&p>0&&u+k<=p
    ? `${row.cup_historical===false?'CUP':'CUP historisch'}: ${u} updates / ${p} image-hostparen${k?' · '+k+' onbekend':''}`
    : 'CUP: geen bevestigde observatie';
  return [runtime,cup].filter(Boolean).join(' · ');
}
export function batchMatches(candidates,query){
  const needle=String(query).trim().toLowerCase();
  return candidates.filter(c=>[c.name,c.host,c.uuid,...c.images.map(i=>i.image)].some(v=>typeof v==='string'&&v.toLowerCase().includes(needle)));
}
const validSection = value => Object.hasOwn(SECTIONS,value);
const validOffset = value => Number.isSafeInteger(value) && value>=0 && value%PAGE_SIZE===0;
const legacyOffset = value => validOffset(value) && value<=10000;
const validId = value => typeof value==='string' && /^[a-f0-9]{64}$/.test(value);
const bounded = timeout => ({timeout,maxTotalTimeout:timeout,resetTimeoutOnProgress:false,allowInputRequired:true});
const record = value => Boolean(value&&typeof value==='object'&&!Array.isArray(value));
// Local presentation of the existing migration checklist, never an execution plan.
// This adapter only supplies topology observations; bare readiness flags are not proof.
// Compact read-only comparison for one stored CUP update row. Only values
// already in the snapshot are shown; unknown stays unknown, never current,
// healthy or zero. CUP has no architecture or release-note evidence here.
const CUP_DIGEST=/^sha256:[a-f0-9]{64}$/;
const UPDATE_TYPES={major:'Major-versie',minor:'Minor-versie',patch:'Patchversie'};
export function cupUpdateDetail(row,cup){
  if(!record(row))return null;
  const historic=row.historical_only!==false||!record(cup)||cup.stale!==false;
  const kind=row.type==='version'?'version':row.type==='digest'?'digest':'unknown';
  const local=Array.isArray(row.local_digests)&&row.local_digests.length>0&&row.local_digests.every(d=>typeof d==='string'&&CUP_DIGEST.test(d))?row.local_digests:null;
  const remote=typeof row.remote_digest==='string'&&CUP_DIGEST.test(row.remote_digest)?row.remote_digest:null;
  const prefix=historic?'laatst gemeld':'door CUP gemeld';
  let running,available,match=null;
  if(kind==='version'){
    running={label:'Draaiende versie ('+prefix+')',values:shown(row.current_version)?[shown(row.current_version)]:[],missing:'Niet door CUP gemeld'};
    const target=shown(row.new_version)??shown(row.new_tag);
    available={label:'Beschikbare versie ('+prefix+')',values:target?[target]:[],missing:'Niet door CUP gemeld'};
  }else if(kind==='digest'){
    running={label:'Lokale digest'+(local&&local.length>1?'s':'')+' ('+prefix+')',values:local??[],missing:'Lokale digest niet door CUP gemeld',mono:true};
    available={label:'Registry-digest ('+prefix+')',values:remote?[remote]:[],missing:'Registry-digest niet door CUP gemeld',mono:true};
    if(local&&remote)match=local.includes(remote)?'same':'different';
  }else{
    running={label:'Draaiende versie',values:[],missing:'Updatetype onbekend; geen vergelijking'};
    available={label:'Beschikbare versie',values:[],missing:'Updatetype onbekend; geen vergelijking'};
  }
  const status=historic?{tone:'historical',text:'Historische CUP-observatie — geen actuele updatestatus'}
    :kind==='unknown'||row.status!=='update_available'?{tone:'unknown',text:'CUP-status onbekend'}
    :match==='same'?{tone:'conflict',text:'Tegenstrijdig CUP-bewijs: registry-digest staat ook lokaal gemeld'}
    :{tone:'update',text:kind==='version'?'CUP meldt een nieuwere versie':'CUP meldt een digestwijziging'};
  const age=Number.isSafeInteger(cup?.age_seconds)&&cup.age_seconds>=0?cup.age_seconds:null;
  const ageText=age===null?'Leeftijd onbekend':age<60?age+' s oud':age<3600?Math.floor(age/60)+' min oud':age<172800?Math.floor(age/3600)+' uur oud':Math.floor(age/86400)+' dagen oud';
  return {status,kind,running,available,match,
    updateType:kind==='version'&&Object.hasOwn(UPDATE_TYPES,row.version_update_type)?UPDATE_TYPES[row.version_update_type]:null,
    inUse:row.in_use===true?'Volgens CUP in gebruik door een container':row.in_use===false?'Volgens CUP niet in gebruik':'Gebruik onbekend',
    host:shown(row.host),image:shown(row.image),
    freshness:{stale:historic,text:(historic?'Niet actueel · ':'')+ageText,source:shown(cup?.scan_mode),last:shown(cup?.last_updated)},
    unavailable:['Architectuur','Release notes'],
    note:'Alleen opgeslagen CUP-bewijs; geen nieuwe scan, geen afgeleide tag, architectuur of release notes en geen uitvoering. Draaiend is geen gezondheids- of databewijs.'};
}
export function migrationChecklist(detail,snapshot){
  const checks=[
    ['source','Bronobject','Geen passende bronidentiteit bevestigd.'],
    ['target','Doel en plaatsing','Geen doel geselecteerd of gecontroleerd.'],
    ['capacity','Doelcapaciteit','Geen capaciteitstoets voor het gekozen doel.'],
    ['volumes','Volumes en opslag','Geen volledige volume-inventaris of overdrachtsbewijs.'],
    ['dependencies','Afhankelijkheden','Geen bevestigd afhankelijkheidsbewijs.'],
    ['impact','Mogelijke vervolgimpact','Geen bevestigde impactobservatie.'],
    ['backup','Back-up','Geen geverifieerde consistente back-up.'],
    ['restore','Hersteltest','Geen geverifieerde hersteltest.'],
    ['consistency','Dataconsistentie','Geen onafhankelijke dataconsistentiecontrole.'],
    ['downtime','Downtime','Geen onderbouwde tijdsinschatting of meting.'],
    ['rollback','Rollback','Geen getest terugvalplan; configuratiehistorie is geen herstelbewijs.'],
    ['verification','Verificatie na migratie','Geen applicatie- of dataverificatie na migratie.']
  ].map(([key,label,note])=>({key,label,note,state:'missing'}));
  const set=(key,state,note)=>Object.assign(checks.find(c=>c.key===key),{state,note});
  const output=(status,note,showRelations=false)=>({status,note,showRelations,checks});
  const markRelations=(state,note)=>{for(const key of ['dependencies','impact'])set(key,state,note)};
  if(!record(detail)||detail.kind!=='migration_evidence'||!record(snapshot)||snapshot.status!=='ok')return output('missing','Geen passende opgeslagen observatie beschikbaar.');
  const sources=typeof detail.id==='string'&&detail.id.trim()&&Array.isArray(snapshot.rows)?snapshot.rows.filter(row=>record(row)&&row.id===detail.id):[];
  if(sources.length!==1||!validId(snapshot.snapshot_id)||(detail.status==='ok'||detail.snapshot_id!==undefined)&&detail.snapshot_id!==snapshot.snapshot_id){
    set('source','conflict','Bronobject of snapshot-ID komt niet overeen.');markRelations('conflict','Bewijs hoort niet aantoonbaar bij deze bron.');
    return output('conflict','Tegenstrijdige bronidentiteit; gebruik dit bewijs niet.');
  }
  if(snapshot.stale!==false||['snapshot_stale','snapshot_changed'].includes(detail.status)){
    set('source','stale','Bronidentiteit uit een verouderde of gewijzigde momentopname.');markRelations('stale','Relaties moeten opnieuw worden waargenomen.');
    return output('stale','Momentopname verouderd, gewijzigd of actualiteit onbekend.');
  }
  set('source','observed',detail.id+' · geselecteerd in de opgeslagen momentopname.');
  if(detail.status!=='ok')return output('missing','Afhankelijkheidsobservatie ontbreekt of is niet bevestigd.');
  // Match the existing server page contract; no completeness claim from a short or mixed page.
  const rows=detail.rows;
  const fields=[['dependencies','direct_dependency','dependency_count','dependency_offset','dependency_has_more'],['impact','potential_downstream_impact','potential_impact_count','impact_offset','impact_has_more']];
  const valid=Array.isArray(rows)&&rows.every(r=>record(r)&&typeof r.id==='string'&&r.id.trim()&&fields.some(f=>f[1]===r.relationship))&&['ok','partial'].includes(detail.collection_status)&&fields.every(([,kind,count,offset,more])=>{
    const n=rows.filter(r=>r.relationship===kind).length;
    return nonnegativeInt(detail[count])&&validOffset(detail[offset])&&detail[offset]<=Math.max(0,detail[count]-1)&&n===Math.min(PAGE_SIZE,detail[count]-detail[offset])&&detail[more]===(detail[offset]+n<detail[count]);
  })&&detail.has_more===(detail.dependency_has_more||detail.impact_has_more);
  if(!valid){markRelations('conflict','Aantallen, paginering of relatie-identiteit zijn niet consistent.');return output('conflict','Tegenstrijdige relatiegegevens; geen volledigheidsclaim.');}
  const partial=detail.collection_status!=='ok'||snapshot.collection_status!=='ok';
  for(const [key,,count,offset,more] of fields){
    const state=partial||detail[offset]>0||detail[more]?'partial':'observed';
    set(key,state,detail[count]+' gemeld'+(state==='partial'?' · beperkte dekking of deelpagina':' · opgeslagen observatie')+'. Nul relaties bewijst geen onafhankelijkheid.');
  }
  let conflict=false;
  for(const key of ['backup','restore','capacity','downtime','rollback']){
    const flag=detail[key+'_verified'];
    if(flag!==undefined&&flag!==null&&flag!==false){set(key,'conflict','Verificatieclaim zonder passend bewijs in deze adapter.');conflict=true;}
  }
  return output(conflict?'conflict':partial||detail.has_more||detail.dependency_offset>0||detail.impact_offset>0?'partial':'observed',conflict?'Onbevestigde verificatieclaim; afzonderlijk bewijs vereist.':'Alleen opgeslagen relatiebewijs; geen uitvoerbaar of geverifieerd migratieplan.',true);
}
// Read-only recovery guidance when the inventory page is not a confirmed
// observation. Earlier rows are already discarded by the controller; this only
// makes the existing stored-snapshot reload visible. It never refreshes,
// collects, replays or decides anything.
export function inventoryRecovery(s){
  const d=s?.data;
  if(s?.phase!=='ready'||s.busy||s.specialist||!record(d)||!['snapshot_changed','unavailable'].includes(d.status))return null;
  const section=SECTIONS[s.entry]??SECTIONS.summary;
  return {status:d.status,label:'Herlaad opgeslagen '+section.toLowerCase(),
    message:d.status==='snapshot_changed'
      ?'De opgeslagen momentopname is intussen vervangen. Eerder getoonde regels worden niet meer als actueel weergegeven.'
      :'Deze gegevens konden niet worden bevestigd. Er worden geen eerdere regels als actueel weergegeven.',
    note:'Herladen leest alleen de laatst opgeslagen momentopname; er wordt niets opnieuw verzameld of uitgevoerd.'};
}
export function parseDomains(input) {
  if(typeof input!=='string')return null;
  const values=input.split(/[\s,]+/).filter(Boolean).sort();
  if(values.length>8||new Set(values).size!==values.length)return null;
  const hosts=new Set();
  for(const value of values){
    if(value.length>256||!/^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}(?::[0-9]{1,5})?$/.test(value))return null;
    const port=value.match(/:(\d+)$/);
    if(port&&(+port[1]<1||+port[1]>65535))return null;
    const host=value.replace(/^https:\/\//,'').replace(/:\d+$/,'');
    if(hosts.has(host))return null;
    hosts.add(host);
  }
  return values;
}
const uuid = value=>typeof value==='string'&&/^[A-Za-z0-9-]{8,64}$/.test(value);
const routesValid = routes=>Array.isArray(routes)&&routes.every(r=>record(r)&&typeof r.component==='string'&&/^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/.test(r.component)&&uuid(r.application_uuid)&&Array.isArray(r.domains)&&r.domains.every(d=>typeof d==='string'&&parseDomains(d)?.length===1)&&parseDomains(r.domains.join('\n'))!==null);
const probePaths=['/','/health','/healthz','/ready','/readyz','/status'];
const complete = r => Boolean(r&&typeof r==='object'&&!Array.isArray(r)&&!r.isError&&!r.is_error&&(r.resultType===undefined||r.resultType==='complete'));
export function unpack(result, section, offset, snapshot=null) {
  const x=result?.structuredContent;
  if(!complete(result) || x?.schema!==1 || x.section!==section || x.offset!==offset) throw Error('Onbevestigde gegevens');
  if(['unavailable','snapshot_changed'].includes(x.status))return x;
  if(x.status!=='ok' || !validId(x.snapshot_id) || (snapshot && x.snapshot_id!==snapshot) ||
     typeof x.stale!=='boolean' || typeof x.cup?.stale!=='boolean')throw Error('Onbevestigde momentopname');
  if(section==='summary'){
    if(!x.counts || typeof x.counts!=='object' || Array.isArray(x.counts))throw Error('Onbekend overzicht');
  }else if(!Array.isArray(x.rows)||x.rows.length>PAGE_SIZE || x.rows.some(row=>!row||typeof row!=='object'||Array.isArray(row)) || !Number.isInteger(x.total) || x.total<0 || typeof x.has_more!=='boolean')throw Error('Onbekende pagina');
  return x;
}
export function createCenter(app,publish,contextFor,transportFor=()=>undefined) {
  let phase='connecting', data=null, specialist=null, health=null, detail=null, endpoint=null, job=null, output=null, postflight=null, igirReport=null, igirLatest=null, cancelReview=null, cancelNonce=null, proposal=null, proposalAttempted=false, batch=null, selected=[], refreshStatus=null, entry='summary', context=contextFor(null), closed=false, busy=false, started=false, initialSeen=false;
  const attemptedPrompts=new Map();
  const state=()=>({phase,data,specialist,health,detail,endpoint,job,output,postflight,igirReport,igirLatest,cancelReview,proposal,proposalAttempted,batch,selected,refreshStatus,entry,context,busy});
  const emit=()=>{if(!closed)publish(state())};
  const stop=(reason='closed')=>{if(closed)return;closed=true;busy=false;phase=reason;publish(state())};
  app.onhostcontextchanged=()=>{if(!closed){context=contextFor(app.getHostContext());emit()}};
  app.onteardown=()=>{stop();return {}};
  app.onclose=()=>stop();
  app.ontoolcancelled=()=>stop('cancelled');
  app.ontoolresult=result=>{
    if(closed||initialSeen||busy)return;
    initialSeen=true;
    const section=result?.structuredContent?.section;
    if(section==='services')entry='services';
    try{data=unpack(result,entry,0)}catch{data={schema:1,section:entry,offset:0,status:'unavailable'}}
    emit();
  };
  return {
    state,
    // Returning from detail is local navigation, never an additional remote read.
    // Refuse while any request/decision is in flight; keep proposal delivery evidence.
    closeDetails(trusted){
      if(!trusted||closed||busy||phase!=='ready')return false;
      health=null;detail=null;endpoint=null;job=null;output=null;postflight=null;igirReport=null;cancelReview=null;cancelNonce=null;
      emit();return true;
    },
    async start(){
      if(started||closed)return;
      started=true;
      try{await app.connect(transportFor(),bounded(8000));if(closed)return;context=contextFor(app.getHostContext());phase='ready';emit()}
      catch{if(!closed){phase='unavailable';emit()}}
    },
    async read(section,offset,trusted,reload=false,query='',sort='source'){
      if(typeof query!=='string'||query.length>200||!['source','name'].includes(sort)||(section==='summary'&&(query||sort!=='source')))return;
      if(!trusted||closed||busy||phase!=='ready'||!validSection(section)||!validOffset(offset)||(section==='summary'&&offset))return;
      if(reload && (section!==entry||offset!==0))return;
      const snapshot=reload?null:data?.snapshot_id;
      if(!reload&&!validId(snapshot))return;
      initialSeen=true;specialist=null;health=null;detail=null;endpoint=null;job=null;output=null;postflight=null;igirReport=null;cancelReview=null;cancelNonce=null;refreshStatus=null;busy=true;emit();
      try{
        const args={section,offset,snapshot_id:snapshot??null};
        if(query||sort!=='source')Object.assign(args,{query,sort});
        const result=await app.callServerTool({name:'homelab_center_page',arguments:args},bounded(8000));
        if(!closed){const next=unpack(result,section,offset,snapshot);if(next.status==='ok'&&((next.query??'')!==query||(next.sort??'source')!==sort))throw Error('Onbevestigde selectie');data=next;}
      }catch{if(!closed)data={schema:1,section,offset,status:'unavailable'}}
      finally{busy=false;emit()}
    },
    async refresh(trusted){
      if(!trusted||closed||busy||phase!=='ready')return;
      initialSeen=true;specialist=null;health=null;detail=null;endpoint=null;job=null;output=null;postflight=null;igirReport=null;cancelReview=null;cancelNonce=null;refreshStatus=null;busy=true;emit();
      const section=data?.section??entry;
      try{
        const result=await app.callServerTool({name:'homelab_center_refresh',arguments:{section}},bounded(120000));
        if(closed)return;
        const x=result?.structuredContent;
        if(!complete(result)||!['busy','unavailable','refreshed'].includes(x?.status))throw Error('Unconfirmed refresh');
        if(x.status==='refreshed')data=unpack({structuredContent:x.page},section,0);
        refreshStatus=x.status;
      }catch{if(!closed)refreshStatus='unavailable'}
      finally{busy=false;emit()}
    },
    async specialistRead(section,offset,trusted,jobFilter='all'){
      const jobOffset=Number.isSafeInteger(offset)&&offset>=0&&offset%PAGE_SIZE===0;
      if(!trusted||closed||busy||phase!=='ready'||!Object.hasOwn(SPECIALISTS,section)||(section==='jobs'?!jobOffset:!legacyOffset(offset))||(section==='igir_storage'&&offset!==0)||!['all','pending','active','history'].includes(jobFilter)||(section!=='jobs'&&jobFilter!=='all'))return;
      initialSeen=true;health=null;detail=null;endpoint=null;job=null;output=null;postflight=null;igirReport=null;cancelReview=null;cancelNonce=null;igirLatest=null;busy=true;emit();
      try{
        const args={section,offset};
        if(jobFilter!=='all')args.job_filter=jobFilter;
        const r=await app.callServerTool({name:'homelab_specialist_page',arguments:args},bounded(35000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.schema!==1||x.section!==section||x.offset!==offset||(x.filter??'all')!==jobFilter||!['ok','unavailable'].includes(x.status)||!Array.isArray(x.rows)||x.rows.length>PAGE_SIZE||x.rows.some(row=>!row||typeof row!=='object'||Array.isArray(row))||typeof x.has_more!=='boolean')throw Error('Unconfirmed specialist observation');
        specialist=x;
      }catch{if(!closed)specialist={section,offset,filter:jobFilter,status:'unavailable',rows:[],has_more:false}}
      finally{busy=false;emit()}
    },
    async igirLatest(trusted){
      if(!trusted||closed||busy||phase!=='ready'||data?.preview===true||specialist?.section!=='igir_reports')return;
      igirLatest=null;busy=true;emit();
      try{
        const r=await app.callServerTool({name:'homelab_igir_latest',arguments:{}},bounded(35000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.schema!==1||x.kind!=='igir_latest'||!['ok','unavailable'].includes(x.status)||!(x.run===null||(typeof x.run==='string'&&/^runs\/[0-9]{8}T[0-9]{6}Z-[0-9]{1,12}$/.test(x.run)))||![null,'exists_identity_unverified','absent_or_inaccessible','unverified'].includes(x.pid_observation))throw Error('Unconfirmed latest run');
        igirLatest=x;
      }catch{if(!closed)igirLatest={status:'unavailable',run:null}}
      finally{busy=false;emit()}
    },
    async igirBrowse(directory,offset,trusted){
      if(!trusted||closed||busy||phase!=='ready'||data?.preview===true||!legacyOffset(offset)||typeof directory!=='string')return;
      const sp=specialist,old=sp?.section==='igir_reports'?sp.directory??'reports':null;
      const root=['reports','runs'].includes(directory);
      const child=(sp?.status==='ok'&&old&&sp.rows.some(r=>r.kind==='directory'&&r.path===directory))||(igirLatest?.status==='ok'&&igirLatest.run===directory);
      const parent=old&&old.includes('/')&&old.slice(0,old.lastIndexOf('/'))===directory;
      if(!(directory===old||((root||child||parent)&&offset===0)))return;
      initialSeen=true;health=null;detail=null;endpoint=null;job=null;output=null;postflight=null;igirReport=null;cancelReview=null;cancelNonce=null;busy=true;emit();
      try{
        const r=await app.callServerTool({name:'homelab_igir_browse',arguments:{directory,offset}},bounded(35000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.schema!==1||x.section!=='igir_reports'||x.directory!==directory||x.offset!==offset||!['ok','unavailable'].includes(x.status)||!Array.isArray(x.rows)||x.rows.length>PAGE_SIZE||!x.rows.every(v=>record(v)&&['file','directory'].includes(v.kind)&&typeof v.path==='string'&&v.path.slice(0,v.path.lastIndexOf('/'))===directory)||typeof x.has_more!=='boolean')throw Error('Unconfirmed Igir directory');
        specialist=x;
      }catch{if(!closed)specialist={section:'igir_reports',directory,offset,status:'unavailable',rows:[],has_more:false}}
      finally{busy=false;emit()}
    },
    async igirRead(path,block,tail,trusted){
      if(!trusted||closed||busy||phase!=='ready'||data?.preview===true||specialist?.section!=='igir_reports'||specialist.status!=='ok'||typeof path!=='string'||!specialist.rows.some(r=>r.kind==='file'&&r.path===path)||!Number.isInteger(block)||block<0||block>10000000||typeof tail!=='boolean'||(tail&&block))return;
      igirReport=null;busy=true;emit();
      try{
        const r=await app.callServerTool({name:'homelab_igir_read',arguments:{path,block,tail}},bounded(35000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.schema!==1||x.kind!=='igir_report'||x.path!==path||x.block!==block||x.tail!==tail||!['ok','unavailable'].includes(x.status))throw Error('Unconfirmed Igir read');
        if(x.status==='ok'&&(x.blocks!==4||typeof x.text!=='string'||x.text.length>65536||typeof x.export_path!=='string'||!/^\/(?:[A-Za-z0-9._@+-]+\/)+$/.test(x.export_path.slice(0,x.export_path.length-path.length))||!x.export_path.endsWith('/'+path)||![true,false,null].includes(x.export_within_limit)||!(x.next_block===null||(!tail&&x.next_block===block+4))||!(x.size_bytes_observed===null||(Number.isSafeInteger(x.size_bytes_observed)&&x.size_bytes_observed>=0))))throw Error('Unconfirmed text page');
        if(x.status==='ok'&&x.summary!==null&&(!record(x.summary)||!record(x.summary.counts)||!record(x.summary.groups)||Object.values(x.summary.counts).some(v=>v!==null&&(!Number.isSafeInteger(v)||v<0))||Object.values(x.summary.groups).some(g=>!record(g)||Object.values(g).some(v=>!Number.isSafeInteger(v)||v<0))))throw Error('Unconfirmed report summary');
        igirReport=x;
      }catch{if(!closed)igirReport={path,block,tail,status:'unavailable',next_block:null}}
      finally{busy=false;emit()}
    },
    async jobDetail(actionId,trusted){
      if(!trusted||closed||busy||phase!=='ready'||data?.preview===true||specialist?.section!=='jobs'||specialist.status!=='ok'||typeof actionId!=='string'||!/^[A-Za-z0-9_-]{32}$/.test(actionId)||!specialist.rows.some(r=>r.id===actionId))return;
      job=null;output=null;postflight=null;igirReport=null;cancelReview=null;cancelNonce=null;busy=true;emit();
      try{
        const r=await app.callServerTool({name:'homelab_job_evidence',arguments:{action_id:actionId}},bounded(8000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.schema!==1||x.id!==actionId||x.kind!=='job'||!['ok','unavailable'].includes(x.status)||!Array.isArray(x.rows)||!x.rows.every(record)||!Array.isArray(x.targets)||!x.targets.every(t=>record(t)&&typeof t.host==='string'&&uuid(t.service_uuid)))throw Error('Unconfirmed job');
        job=x;
      }catch{if(!closed)job={id:actionId,status:'unavailable',rows:[],targets:[]}}
      finally{busy=false;emit()}
    },
    async jobOutput(runId,direction,trusted){
      if(!trusted||closed||busy||phase!=='ready'||data?.preview===true||job?.status!=='ok'||
         typeof runId!=='string'||!/^[A-Za-z0-9_-]{32}$/.test(runId)||
         !job.rows.some(r=>r.output_run===runId&&r.output_state!=='expired')||
         !['start','next','previous','refresh'].includes(direction))return;
      const current=output?.run_id===runId?output:null;
      let offset=0,history=[];
      if(direction!=='start'){
        if(!current||current.status!=='ok')return;
        history=[...current.history];offset=current.offset;
        if(direction==='previous'){if(!history.length)return;offset=history.pop()}
        if(direction==='next'){if(current.next_offset===null||current.next_offset<=offset)return;history.push(offset);offset=current.next_offset}
      }
      const actionId=job.id;busy=true;emit();
      try{
        const r=await app.callServerTool({name:'homelab_job_output_page',arguments:{action_id:actionId,run_id:runId,offset}},bounded(8000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.schema!==1||x.kind!=='job_output'||x.id!==actionId||x.run_id!==runId||x.offset!==offset||x.status!=='ok'||x.sanitized!==true||
           !['running','complete','partial','interrupted'].includes(x.state)||typeof x.text!=='string'||!Number.isSafeInteger(x.bytes)||x.bytes<0||x.bytes>16384||new TextEncoder().encode(x.text).length!==x.bytes||
           !Number.isSafeInteger(x.available_bytes)||x.available_bytes<offset+x.bytes||!validId(x.sha256)||
           x.next_offset!==(offset+x.bytes<x.available_bytes||x.state==='running'?offset+x.bytes:null))throw Error('Unconfirmed stored output');
        output={...x,history};
      }catch{if(!closed)output={id:actionId,run_id:runId,status:'unavailable',offset,history}}
      finally{busy=false;emit()}
    },
    async jobCancelOffer(trusted){
      const active=job?.can_stop_transfer===true&&job?.action==='file_page'&&['executing','failed_or_unknown'].includes(job.job_state);
      if(!trusted||closed||busy||phase!=='ready'||data?.preview===true||job?.status!=='ok'||(!active&&!['pending','queued'].includes(job.job_state)))return;
      const legacy=!active&&job.job_state==='queued'&&['file_page','file_download','file_upload'].includes(job.action);
      const actionId=job.id;cancelReview=null;cancelNonce=null;busy=true;emit();
      try{
        const r=await app.callServerTool({name:active?'homelab_active_transfer_stop_offer':legacy?'homelab_transfer_cancel_offer':'homelab_action_cancel_offer',arguments:{action_id:actionId}},bounded(8000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.id!==actionId||!['ready',active?'not_stoppable':legacy?'not_queued':'not_withdrawable'].includes(x.status))throw Error('Unconfirmed withdrawal review');
        if(x.status==='ready'){
          const nonce=r?._meta?.cancel_nonce;
          if(x.host!==job.host||x.action!==job.action||(!legacy&&x.expected_state!==job.job_state)||!Number.isInteger(x.expires)||typeof nonce!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(nonce))throw Error('Private cancellation capability unavailable');
          cancelNonce=nonce;
        }
        cancelReview=x.status==='ready'?{id:actionId,status:x.status,host:x.host,action:x.action,expires:x.expires,...(!legacy?{expected_state:x.expected_state}:{}),...(active?{active:true}:{})}:{id:actionId,status:x.status};
      }catch{if(!closed)cancelReview={id:actionId,status:'unavailable'}}
      finally{busy=false;emit()}
    },
    async jobCancelConfirm(trusted){
      if(!trusted||closed||busy||phase!=='ready'||!cancelNonce||cancelReview?.status!=='ready'||job?.id!==cancelReview.id)return;
      const actionId=cancelReview.id,nonce=cancelNonce,active=cancelReview.active===true,legacy=cancelReview.expected_state===undefined;
      cancelNonce=null;cancelReview={id:actionId,status:'sending'};busy=true;emit();
      try{
        const r=await app.callServerTool({name:active?'homelab_active_transfer_stop_confirm':legacy?'homelab_transfer_cancel_confirm':'homelab_action_cancel_confirm',arguments:{action_id:actionId,cancel_token:nonce}},bounded(active?20000:8000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.id!==actionId||!(active?['stop_requested','stop_unconfirmed','session_closed','not_stoppable']:legacy?['cancelled_before_execution','not_queued']:['cancelled_before_execution','rejected_before_approval','not_withdrawable']).includes(x.status)||(['cancelled_before_execution','rejected_before_approval'].includes(x.status)&&x.state!=='rejected'))throw Error('Unconfirmed withdrawal');
        cancelReview=x;
      }catch{if(!closed)cancelReview={id:actionId,status:'failed_or_unconfirmed'}}
      finally{busy=false;emit()}
      // Refresh exactly this existing job once, regardless of lost response.
      if(!closed){
        const outcome=cancelReview;
        busy=true;emit();
        try{
          const r=await app.callServerTool({name:'homelab_job_evidence',arguments:{action_id:actionId}},bounded(8000));
          if(closed)return;
          const x=r?.structuredContent;
          if(complete(r)&&x?.schema===1&&x.id===actionId&&x.kind==='job'&&x.status==='ok'&&Array.isArray(x.rows)&&x.rows.every(record)&&Array.isArray(x.targets)&&x.targets.every(t=>record(t)&&typeof t.host==='string'&&uuid(t.service_uuid))){
            job=x;
            if(x.job_state==='rejected'&&['cancelled_before_execution','rejected_before_approval'].includes(x.rows[0]?.outcome))cancelReview={id:actionId,status:x.rows[0].outcome,state:'rejected'};
            else if(active&&x.transfer_session_phase==='closed')cancelReview={id:actionId,status:'session_closed'};
            else cancelReview=outcome;
          }
        }catch{}
        finally{busy=false;emit()}
      }
    },
    async jobPostflight(host,serviceUuid,trusted){
      if(!trusted||closed||busy||phase!=='ready'||data?.preview===true||job?.status!=='ok'||!job.targets.some(t=>t.host===host&&t.service_uuid===serviceUuid))return;
      const actionId=job.id;postflight=null;busy=true;emit();
      try{
        const r=await app.callServerTool({name:'homelab_job_postflight',arguments:{action_id:actionId,host,service_uuid:serviceUuid}},bounded(120000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.schema!==1||x.id!==actionId||x.kind!=='job_postflight'||!['ok','unavailable','placement_changed'].includes(x.status)||!Array.isArray(x.rows)||!x.rows.every(record))throw Error('Unconfirmed postflight');
        if(x.status==='ok'&&(x.host!==host||x.service_uuid!==serviceUuid||![true,false,null].includes(x.matches_recorded_runtime)))throw Error('Unconfirmed target');
        postflight=x;
      }catch{if(!closed)postflight={status:'unavailable',rows:[]}}
      finally{busy=false;emit()}
    },
    async hostHealth(host,trusted){
      if(!trusted||closed||busy||phase!=='ready'||data?.section!=='hosts'||data.status!=='ok'||typeof host!=='string'||!data.rows.some(r=>r.host===host))return;
      health=null;specialist=null;detail=null;endpoint=null;job=null;output=null;postflight=null;igirReport=null;cancelReview=null;cancelNonce=null;busy=true;emit();
      try{
        const r=await app.callServerTool({name:'homelab_host_health',arguments:{host}},bounded(35000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.schema!==1||x.host!==host||!['ok','partial','unavailable'].includes(x.status)||!Number.isInteger(x.observed_at)||(['ok','partial'].includes(x.status)&&(!x.metrics||typeof x.metrics!=='object'||Array.isArray(x.metrics)||Object.values(x.metrics).some(v=>v!==null&&!(typeof v==='number'&&Number.isFinite(v))))))throw Error('Unconfirmed health');
        health=x;
      }catch{if(!closed)health={host,status:'unavailable'}}
      finally{busy=false;emit()}
    },
    async serviceDetail(nodeId,trusted,view='detail',deploymentOffset=0){
      if(!['detail','runtime'].includes(view)||!Number.isSafeInteger(deploymentOffset)||deploymentOffset<0||deploymentOffset%DEPLOYMENT_PAGE_SIZE||view==='runtime'&&deploymentOffset)return;
      if(!trusted||closed||busy||phase!=='ready'||data?.section!=='services'||data.status!=='ok'||typeof nodeId!=='string'||!data.rows.some(r=>r.id===nodeId))return;
      const snapshot=data.snapshot_id;
      if(deploymentOffset&&(detail?.kind!=='deployments'||detail.status!=='ok'||detail.id!==nodeId||detail.snapshot_id!==snapshot||!((deploymentOffset===detail.deployment_offset+DEPLOYMENT_PAGE_SIZE&&detail.has_more)||deploymentOffset===detail.deployment_offset-DEPLOYMENT_PAGE_SIZE)))return;
      detail=null;endpoint=null;job=null;output=null;postflight=null;igirReport=null;cancelReview=null;cancelNonce=null;specialist=null;health=null;busy=true;emit();
      try{
        const r=await app.callServerTool({name:view==='runtime'?'homelab_service_runtime':'homelab_service_detail',arguments:{node_id:nodeId,snapshot_id:snapshot,...(deploymentOffset?{deployment_offset:deploymentOffset}:{})}},bounded(35000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.schema!==1||x.id!==nodeId||x.snapshot_id!==snapshot||!['ok','unavailable','unsupported','snapshot_changed','snapshot_stale'].includes(x.status)||!Array.isArray(x.rows)||(view!=='runtime'&&x.rows.length>101)||x.rows.some(row=>!row||typeof row!=='object'||Array.isArray(row)))throw Error('Unconfirmed service detail');
        if(view==='runtime'&&x.kind!=='runtime')throw Error('Unconfirmed runtime');
        if(x.status==='ok'&&deploymentOffset&&x.kind!=='deployments')throw Error('Unconfirmed deployment page');
        if(x.kind==='deployments'&&x.status==='ok'&&(x.deployment_offset!==deploymentOffset||x.coverage!=='live_deployment_page_not_immutable_history'||typeof x.has_more!=='boolean'||x.rows.length>DEPLOYMENT_PAGE_SIZE||x.has_more&&x.rows.length!==DEPLOYMENT_PAGE_SIZE))throw Error('Unconfirmed deployment page');
        if(x.kind==='configuration'&&x.status==='ok'&&x.applications!==null&&x.applications!==undefined&&!routesValid(x.applications))throw Error('Unconfirmed routes');
        if(x.kind==='configuration'&&x.status==='ok'&&x.configuration_comparison!==undefined&&!configurationComparisonValid(x.configuration_comparison))throw Error('Unconfirmed configuration comparison');
        detail=x;
      }catch{if(!closed)detail={id:nodeId,kind:view==='runtime'?'runtime':undefined,status:'unavailable',rows:[]}}
      finally{busy=false;emit()}
    },
    async serviceEndpoint(component,domain,path,trusted){
      if(!trusted||closed||busy||phase!=='ready'||data?.preview!==false||detail?.kind!=='configuration'||detail.status!=='ok'||!probePaths.includes(path)||!routesValid(detail.applications)||!detail.applications.some(r=>r.component===component&&r.domains.includes(domain)))return;
      const nodeId=detail.id,snapshot=detail.snapshot_id;
      endpoint=null;busy=true;emit();
      try{
        const r=await app.callServerTool({name:'homelab_service_endpoint',arguments:{node_id:nodeId,snapshot_id:snapshot,component,domain,path}},bounded(120000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.schema!==1||x.id!==nodeId||x.snapshot_id!==snapshot||x.kind!=='endpoint'||!['ok','unavailable','unsupported','snapshot_changed','snapshot_stale'].includes(x.status)||!Array.isArray(x.rows)||x.rows.length>1||!x.rows.every(record))throw Error('Unconfirmed endpoint');
        if(x.status==='ok'&&(x.component!==component||x.domain!==domain||x.path!==path||x.host!==detail.host||x.service_uuid!==detail.service_uuid||x.rows.length!==1))throw Error('Unconfirmed route');
        endpoint=x;
      }catch{if(!closed)endpoint={kind:'endpoint',status:'unavailable',rows:[]}}
      finally{busy=false;emit()}
    },
    async migrationEvidence(nodeId,trusted,dependencyOffset=0,impactOffset=0){
      if(!trusted||closed||busy||phase!=='ready'||!['hosts','containers','services'].includes(data?.section)||data.status!=='ok'||data.stale!==false||typeof nodeId!=='string'||!data.rows.some(r=>r.id===nodeId))return;
      if(!validOffset(dependencyOffset)||!validOffset(impactOffset))return;
      if((dependencyOffset||impactOffset)&&(detail?.kind!=='migration_evidence'||detail.status!=='ok'||detail.id!==nodeId||detail.snapshot_id!==data.snapshot_id||dependencyOffset>=Math.max(PAGE_SIZE,detail.dependency_count)||impactOffset>=Math.max(PAGE_SIZE,detail.potential_impact_count)))return;
      const snapshot=data.snapshot_id;
      detail=null;endpoint=null;job=null;output=null;postflight=null;igirReport=null;cancelReview=null;cancelNonce=null;specialist=null;health=null;busy=true;emit();
      try{
        const r=await app.callServerTool({name:'homelab_migration_evidence',arguments:{node_id:nodeId,snapshot_id:snapshot,...(dependencyOffset?{dependency_offset:dependencyOffset}:{}),...(impactOffset?{impact_offset:impactOffset}:{})}},bounded(8000));
        if(closed)return;
        const x=r?.structuredContent;
        if(!complete(r)||x?.schema!==1||x.id!==nodeId||x.snapshot_id!==snapshot||x.kind!=='migration_evidence'||!['ok','unavailable','snapshot_changed','snapshot_stale'].includes(x.status)||!Array.isArray(x.rows)||x.rows.length>50||x.rows.some(row=>!row||typeof row!=='object'||Array.isArray(row)))throw Error('Unconfirmed migration evidence');
        if(x.status==='ok'){
          if(!['ok','partial'].includes(x.collection_status)||!Number.isSafeInteger(x.dependency_count)||!Number.isSafeInteger(x.potential_impact_count)||x.dependency_count<0||x.potential_impact_count<0||x.dependency_offset!==dependencyOffset||x.impact_offset!==impactOffset||typeof x.dependency_has_more!=='boolean'||typeof x.impact_has_more!=='boolean'||x.has_more!==(x.dependency_has_more||x.impact_has_more))throw Error('Unconfirmed migration coverage');
          for(const [kind,count,offset,more] of [['direct_dependency',x.dependency_count,dependencyOffset,x.dependency_has_more],['potential_downstream_impact',x.potential_impact_count,impactOffset,x.impact_has_more]]){
            const length=x.rows.filter(row=>row.relationship===kind).length;
            if(length!==Math.min(PAGE_SIZE,Math.max(0,count-offset))||more!==(offset+length<count))throw Error('Unconfirmed migration page');
          }
          if(x.rows.some(row=>!['direct_dependency','potential_downstream_impact'].includes(row.relationship)))throw Error('Unknown migration relationship');
        }
        detail=x;
      }catch{if(!closed)detail={id:nodeId,kind:'migration_evidence',status:'unavailable',rows:[]}}
      finally{busy=false;emit()}
    },
    async batchDiscover(trusted){
      if(!trusted||closed||busy||phase!=='ready'||entry!=='services'||data?.preview===true)return;
      initialSeen=true;batch=null;selected=[];busy=true;emit();
      try{
        const result=await app.callServerTool({name:'homelab_batch_candidates',arguments:{}},bounded(240000));
        if(closed)return;
        const x=result?.structuredContent;
        if(!complete(result)||x?.schema!==1||x.status!=='ok'||!Array.isArray(x.candidates)||!Array.isArray(x.excluded)||!Number.isInteger(x.max_stacks)||x.max_stacks<1||typeof x.cup_last_updated!=='string')throw Error('Unconfirmed CUP discovery');
        if(x.candidates.some(c=>!c||typeof c.host!=='string'||!c.host||typeof c.uuid!=='string'||!/^[A-Za-z0-9-]{8,64}$/.test(c.uuid)||!Array.isArray(c.images)||!Array.isArray(c.components)||!Array.isArray(c.databases)||!c.images.every(record)||!c.components.every(record))||!x.excluded.every(record)||new Set(x.candidates.map(c=>c.uuid)).size!==x.candidates.length)throw Error('Invalid candidate identities');
        batch=x;
      }catch{if(!closed)batch={status:'unavailable',candidates:[],excluded:[]}}
      finally{busy=false;emit()}
    },
    toggleBatch(uuid,trusted){
      if(!trusted||closed||busy||phase!=='ready'||batch?.status!=='ok'||!batch.candidates.some(c=>c.uuid===uuid))return;
      if(selected.includes(uuid))selected=selected.filter(id=>id!==uuid);
      else if(selected.length<batch.max_stacks)selected=[...selected,uuid];
      emit();
    },
    selectBatch(ids,trusted){
      if(!trusted||closed||busy||phase!=='ready'||batch?.status!=='ok'||!Array.isArray(ids)||ids.length>batch.max_stacks||new Set(ids).size!==ids.length||ids.some(id=>!batch.candidates.some(c=>c.uuid===id)))return;
      selected=[...ids];emit();
    },
    async requestProposal(kind,nodeId,operation,trusted){
      if(!trusted||closed||busy||phase!=='ready'||data?.preview===true)return;
      let prompt;
      if(kind==='batch_selection'&&entry==='services'&&batch?.status==='ok'&&selected.length>0&&selected.length<=batch.max_stacks){
        const targets=selected.map(id=>batch.candidates.find(c=>c.uuid===id)).map(c=>[c.host,c.uuid]);
        prompt='Bereid uitsluitend één nieuw batchplan ter menselijke goedkeuring voor via coolify_batch_prepare met targets='+JSON.stringify(targets)+'. Toon de originele goedkeuringskaart. Voer niets uit zonder mijn afzonderlijke menselijke goedkeuring.';
      }else if(kind==='igir_export'&&igirReport?.status==='ok'&&igirReport.path===nodeId&&igirReport.export_within_limit!==false&&specialist?.section==='igir_reports'&&specialist.rows.some(r=>r.kind==='file'&&r.path===nodeId)){
        prompt='Bereid uitsluitend één originele menselijke goedkeuringskaart voor via file_download met host="qnap", path='+JSON.stringify(igirReport.export_path)+'. Exporteer uitsluitend dit rapportbestand. Voer niets uit zonder mijn afzonderlijke menselijke goedkeuring.';
      }else if(['approval_card','job_dashboard','job_apply','job_download','job_output_download'].includes(kind)&&job?.status==='ok'&&job.id===nodeId&&specialist?.section==='jobs'&&specialist.rows.some(r=>r.id===nodeId)){
        if(kind==='approval_card'){
          if(job.job_state!=='pending'||!Number.isInteger(job.expires)||job.expires<=Date.now()/1000)return;
          prompt='Heropen uitsluitend de bestaande menselijke approval_card voor action_id='+JSON.stringify(job.id)+'. Geen nieuwe actie, geen verlenging van de vervaltijd en geen uitvoering.';
        }else if(kind==='job_dashboard'){
          if(job.job_state==='pending')return;
          prompt='Open uitsluitend het bestaande job_dashboard voor action_id='+JSON.stringify(job.id)+'. Geen nieuwe actie of uitvoering.';
        }else if(kind==='job_output_download'){
          if(typeof operation!=='string'||!job.rows.some(r=>r.output_run===operation)||output?.status!=='ok'||output.run_id!==operation||output.state==='running')return;
          prompt='Gebruik uitsluitend het bestaande read-only job_output_download voor action_id='+JSON.stringify(job.id)+', run_id='+JSON.stringify(operation)+'. Lever de bestaande gesanitiseerde resource-delen op vanaf offset 0 volgens next_offset. Geen uitvoering of herhaling van de taak.';
        }else if(kind==='job_download'){
          if(job.can_request_download_result!==true)return;
          prompt='Gebruik uitsluitend het oorspronkelijke read-only file_download_result voor action_id='+JSON.stringify(job.id)+'. Toon de bestaande binaire resource-link indien nog beschikbaar. Geen nieuwe export, geen base64 en geen uitvoering.';
        }else if(job.can_request_configuration_apply===true&&job.targets.length===1){
          const t=job.targets[0];
          prompt='Controleer de exacte eerdere configuratieactie en maak uitsluitend indien ondersteund één originele menselijke goedkeuringskaart via coolify_deploy_service met host='+JSON.stringify(t.host)+', service_uuid='+JSON.stringify(t.service_uuid)+', configuration_action_id='+JSON.stringify(job.id)+'. Voer niets uit zonder mijn afzonderlijke menselijke goedkeuring.';
        }else return;
      }else if(data?.status!=='ok'||data.preview!==false)return;
      else if(['container_lifecycle','service_update','service_configure','service_deploy'].includes(kind)&&data.section==='services'){
        if(!detail||detail.id!==nodeId||detail.snapshot_id!==data.snapshot_id||detail.status!=='ok'||!uuid(detail.service_uuid)||typeof detail.host!=='string'||!data.rows.some(r=>r.id===nodeId&&r.host===detail.host&&r.kind==='compose'))return;
        const target='host='+JSON.stringify(detail.host)+', service_uuid='+JSON.stringify(detail.service_uuid);
        if(kind==='container_lifecycle'&&detail.kind==='runtime'&&record(operation)&&['start','stop','restart'].includes(operation.action)&&typeof operation.container==='string'&&/^[a-f0-9]{64}$/.test(operation.container)&&detail.rows.some(r=>r.id===operation.container)){
          prompt='Bereid uitsluitend één originele menselijke goedkeuringskaart voor via prepare_container_action met host='+JSON.stringify(detail.host)+', container='+JSON.stringify(operation.container)+', action='+JSON.stringify(operation.action)+'. Herverifieer de actuele containeridentiteit. Voer niets uit zonder mijn afzonderlijke menselijke goedkeuring.';
        }else if(kind==='service_update'&&detail.kind==='runtime'){
          prompt='Bereid uitsluitend één originele menselijke goedkeuringskaart voor via coolify_update met '+target+'. Herverifieer de huidige stack en impact op alle componenten. Voer niets uit zonder mijn afzonderlijke menselijke goedkeuring.';
        }else if(kind==='service_deploy'&&detail.kind==='runtime'&&detail.rows.length===0){
          prompt='Controleer eerst of deze service in aanmerking komt voor de oorspronkelijke eerste-deploymentprocedure. Bereid uitsluitend indien ondersteund één originele menselijke goedkeuringskaart voor via coolify_deploy_service met '+target+'. Voer niets uit zonder mijn afzonderlijke menselijke goedkeuring.';
        }else if(kind==='service_configure'&&detail.kind==='configuration'&&detail.rows[0]?.managed_native===true&&routesValid(detail.applications)&&record(operation)){
          const route=detail.applications.find(r=>r.component===operation.component),domains=parseDomains(operation.input);
          if(!route||domains===null||JSON.stringify(domains)===JSON.stringify([...route.domains].sort()))return;
          prompt='Bereid uitsluitend één originele menselijke goedkeuringskaart voor via coolify_configure_service met '+target+', component='+JSON.stringify(route.component)+', domains='+JSON.stringify(domains)+'. Herverifieer het actuele domeinverschil en de bestaande voorwaarden. Geen automatische deployment, geen env-wijzigingen en geen uitvoering zonder mijn afzonderlijke menselijke goedkeuring.';
        }else return;
      }
      else if(kind==='batch_discovery'&&entry==='services'){
        prompt='Gebruik uitsluitend de oorspronkelijke Homelab MCP-tool coolify_batch_discover voor een nieuwe read-only CUP-observatie en batchselectie. Toon de afzonderlijke selectiewidget. Bereid nog geen actie voor en voer niets uit.';
      }else if(kind==='proxmox_power'&&data.section==='topology_proxmox'&&data.stale===false&&data.collection_status==='ok'){
        const row=data.rows.find(r=>r.id===nodeId);
        if(!row||row.kind!=='pve_guest'||row.template!==false||!['1','2'].includes(row.cluster_slot)||!Number.isInteger(row.vmid)||row.vmid<100||row.vmid>999999999||row.id!==('pve:'+row.cluster_slot+':'+row.vmid)||!['start','shutdown','reboot','stop'].includes(operation))return;
        if(operation==='start'?row.state!=='stopped':row.state!=='running')return;
        prompt='Bereid uitsluitend één originele menselijke goedkeuringskaart voor via prepare_proxmox_power met cluster_slot='+JSON.stringify(row.cluster_slot)+', vmid='+row.vmid+', operation='+JSON.stringify(operation)+'. Herverifieer de actuele gastidentiteit en status. Voer niets uit zonder mijn afzonderlijke menselijke goedkeuring.';
      }else return;
      if(!['job_download','job_output_download'].includes(kind)&&attemptedPrompts.has(prompt)){proposal=attemptedPrompts.get(prompt);emit();return}
      proposalAttempted=true;
      proposal={status:'unsupported',prompt};attemptedPrompts.set(prompt,proposal);emit();
      let caps;
      try{caps=app.getHostCapabilities()}catch{return}
      const text=caps?.message?.text;
      if(!text||typeof text!=='object'||Array.isArray(text)||typeof app.sendMessage!=='function')return;
      busy=true;proposal={status:'sending',prompt};emit();
      try{
        const r=await app.sendMessage({role:'user',content:[{type:'text',text:prompt}]},bounded(15000));
        if(closed)return;
        if(!complete(r)||r.success===false||r.error)throw Error('Unconfirmed message');
        proposal={status:'accepted_unconfirmed',prompt};
      }catch{if(!closed)proposal={status:'failed_or_unconfirmed',prompt}}
      finally{attemptedPrompts.set(prompt,proposal);busy=false;emit()}
    },
    async dispose(){stop();await app.close()}
  };
}
