// Separate owner-reviewed source manifest. Never auto-populate it from a build.
import assert from 'node:assert/strict';
import {readFileSync as read,writeFileSync as write} from 'node:fs';
import {createHash} from 'node:crypto';
const reviewed=JSON.parse(read('native-reviewed.json','utf8'));
const kinds=['approval','dashboard','center'];
const noticeBytes=read('native-candidates/THIRD_PARTY_NOTICES.txt');
const noticeDigest=read('native-candidates/THIRD_PARTY_NOTICES.sha256','ascii').trim();
assert.ok(noticeBytes.length>0&&/^[a-f0-9]{64}$/.test(noticeDigest));
assert.equal(createHash('sha256').update(noticeBytes).digest('hex'),noticeDigest,'Companion notices changed');
assert.deepEqual(Object.keys(reviewed).sort(),[...kinds].sort());
for(const kind of kinds){
  const expected=reviewed[kind];
  assert.ok(typeof expected==='string'&&/^[a-f0-9]{64}$/.test(expected),'Review required: '+kind);
  const bytes=read('native-candidates/native_'+kind+'.html');
  assert.equal(createHash('sha256').update(bytes).digest('hex'),expected,'Artifact changed: '+kind);
}
for(const kind of kinds)write('native-candidates/native_'+kind+'.sha256',reviewed[kind]+'\n');
