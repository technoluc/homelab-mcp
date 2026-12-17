// Produce deterministic build artifacts and integrity digests, not human release approval.
import assert from 'node:assert/strict';
import {readFileSync as read,writeFileSync as write,mkdirSync,readdirSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';
const cwd=fileURLToPath(new URL('.',import.meta.url));
const sha=b=>createHash('sha256').update(b).digest('hex');
const exec=(file,args,env=process.env)=>execFileSync(file,args,{cwd,env,stdio:'inherit'});
assert.equal(process.version,'v22.16.0');
assert.equal(sha(read(resolve(cwd,'package-lock.json'))),'ee545467cff15882fe1bffc9bde8bdd02287da23ca9b9f36bf0558a24031f856');
const probe=read(resolve(cwd,'dist/index.html'));
assert.equal(sha(probe),'f27cd5e94e44b17d75b6d9b7c9672ffa4145b11792fa6c874915470f06ddef2d','Build and verify exact SDK probe first');
const notice=probe.toString().match(/<details id="homelab-third-party-notices"[\s\S]*?<\/details>/g);
assert.equal(notice?.length,1);
const reviewed=['@modelcontextprotocol/client','@modelcontextprotocol/core','@modelcontextprotocol/ext-apps','@openai/apps-sdk-ui','clsx','lodash.debounce','react','react-dom','react-merge-refs','scheduler','tailwindcss','usehooks-ts','zod','@types/katex','katex'].map(x=>'node_modules/'+x);
const configs={
  approval:['vite.approval.config.mjs','native-approval/generated-approval'],
  dashboard:['vite.approval.config.mjs','native-approval/generated-dashboard'],
  center:['vite.center.config.mjs','native-center']
};
exec(process.execPath,['native-approval/prepare.mjs']);
exec(process.execPath,['--test','native-center/model.test.mjs']);
const out=resolve(cwd,'native-candidates');mkdirSync(out,{recursive:true});
// Preserve the exact reviewed notices once in the candidate distribution.
// A standalone remote widget is not itself a complete licensing distribution;
// review the companion-file delivery before authorizing a release.
const noticeText=notice[0].match(/<pre[^>]*>([\s\S]*?)<\/pre>/)?.[1];
assert.ok(noticeText,'Missing reviewed notice text');
const notices=Buffer.from(noticeText.replaceAll('&lt;','<').replaceAll('&gt;','>').replaceAll('&amp;','&')+'\n');
assert.equal(sha(notices),'17d16669e6ef323d9552b9b93abc96ad4b2a26146e9e1c4703961d14494f5700','Notice content changed: review canonical repository notices');
write(resolve(out,'THIRD_PARTY_NOTICES.txt'),notices);
write(resolve(out,'THIRD_PARTY_NOTICES.sha256'),sha(notices)+'\n');
const manifest={};
function build(kind){
  const [config,dir]=configs[kind];
  exec(resolve(cwd,'node_modules/.bin/vite'),['build','--config',config],{...process.env,HOMELAB_WIDGET_KIND:kind});
  const artifact=resolve(cwd,dir,'dist/index.html');
  assert.deepEqual(readdirSync(resolve(cwd,dir,'dist')),['index.html']);
  const graph=JSON.parse(read(resolve(cwd,dir,'graph.json'),'utf8'));
  const found=new Set();
  for(const id of [...graph.modules,...graph.watchFiles.filter(x=>x.endsWith('.css'))]){
    const clean=id.replace(/^\0/,'').split('?')[0];if(!clean.includes('/node_modules/'))continue;
    const rel=clean.slice(clean.indexOf('/node_modules/')+1);
    const k=reviewed.find(x=>rel===x||rel.startsWith(x+'/'));assert.ok(k,'Unreviewed dependency '+rel);found.add(k);
  }
  assert.ok(found.has('node_modules/@modelcontextprotocol/ext-apps')&&found.has('node_modules/@openai/apps-sdk-ui'));
  exec(process.execPath,['sanitize-bundle.mjs',artifact]);
  let html=read(artifact,'utf8');
  assert.equal(html.split('</body>').length,2);
  assert.equal(html.split('__HOMELAB_WIDGET_BUILD__').length,2);
  assert.match(html,/Widgetbuild: __HOMELAB_WIDGET_BUILD__/);
  assert.doesNotMatch(html,/<(?:script|img|iframe|link)\b[^>]*\b(?:src|href)\s*=/i);
  assert.doesNotMatch(html,/@import\s*(?:url\s*\(|["'])/i);
  assert.ok(!html.includes('id="homelab-third-party-notices"'));
  // No visible or hidden license block is transmitted with native app HTML.
  // The full unmodified notices accompany the candidate as one separate file.
  const bytes=Buffer.from(html);
  return {bytes,sha256:sha(bytes),packages:[...found].sort()};
}
for(const kind of Object.keys(configs)){
  const first=build(kind),second=build(kind);
  assert.equal(first.sha256,second.sha256,'Non-deterministic '+kind);
  assert.deepEqual(first.packages,second.packages);
  write(resolve(out,'native_'+kind+'.html'),first.bytes);
  write(resolve(out,'native_'+kind+'.sha256'),first.sha256+'\n');
  manifest[kind]={sha256:first.sha256,bytes:first.bytes.length,packages:first.packages};
}
write(resolve(out,'candidate-manifest.json'),JSON.stringify(manifest,null,2)+'\n');
console.log('REVIEW REQUIRED — candidate artifacts only',JSON.stringify(manifest));
