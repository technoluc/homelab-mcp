// Deterministic notices for the reviewed, pinned SDK pilot.
// Review rendered module/CSS provenance again whenever the lock or bundle changes.
import { readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
const root = process.argv[2] ?? dirname(fileURLToPath(import.meta.url));
const artifact = process.argv[3] ?? resolve(root, 'dist/index.html');
const reviewed = [
  [
    "@modelcontextprotocol/client",
    "2.5.0",
    "LICENSE",
    "0382b0057770ca05e9c350a50aa3b1c1fea84da0bc81d723bf00b9aa841be58a"
  ],
  [
    "@modelcontextprotocol/core",
    "2.5.0",
    "LICENSE",
    "0382b0057770ca05e9c350a50aa3b1c1fea84da0bc81d723bf00b9aa841be58a"
  ],
  [
    "@modelcontextprotocol/ext-apps",
    "2.1.0",
    "LICENSE",
    "0382b0057770ca05e9c350a50aa3b1c1fea84da0bc81d723bf00b9aa841be58a"
  ],
  [
    "@openai/apps-sdk-ui",
    "0.2.2",
    "LICENSE",
    "f26a46776c890b0d7b45d042cb8a78fdca9c4742a5c7fd97f0f53767411b1cc6"
  ],
  [
    "@types/katex",
    "0.16.8",
    "LICENSE",
    "c2cfccb812fe482101a8f04597dfc5a9991a6b2748266c47ac91b6a5aae15383"
  ],
  [
    "clsx",
    "2.1.1",
    "license",
    "9a9edad7baae52622bddf3c15b2ef8a33d2c89f2d25408ad13e8a7481c6b0c97"
  ],
  [
    "katex",
    "0.18.2",
    "LICENSE",
    "766ccc1f306c885aa45542a9846bbd0a505b27a0374f146778171c2254ce18e3"
  ],
  [
    "lodash.debounce",
    "4.0.8",
    "LICENSE",
    "ffd8b33b354585f4ce119f19c53728281e48a97b074491eb6bf6d5c5ff305272"
  ],
  [
    "react",
    "19.2.7",
    "LICENSE",
    "da6d3703ed11cbe42bd212c725957c98da23cbff1998c05fa4b3d976d1a58e93"
  ],
  [
    "react-dom",
    "19.2.7",
    "LICENSE",
    "da6d3703ed11cbe42bd212c725957c98da23cbff1998c05fa4b3d976d1a58e93"
  ],
  [
    "react-merge-refs",
    "2.1.1",
    "LICENSE",
    "ab279d396fd279188cec77662c3298690ad468c59985c0e2a5027a3b4275e38f"
  ],
  [
    "scheduler",
    "0.27.0",
    "LICENSE",
    "da6d3703ed11cbe42bd212c725957c98da23cbff1998c05fa4b3d976d1a58e93"
  ],
  [
    "tailwindcss",
    "4.1.18",
    "LICENSE",
    "60e0b68c0f35c078eef3a5d29419d0b03ff84ec1df9c3f9d6e39a519a5ae7985"
  ],
  [
    "usehooks-ts",
    "3.1.1",
    "LICENSE",
    "24eefa8efca11bec72b94aba31f5d38afc49debbfdb58ec3e3ae9fe24a828cca"
  ],
  [
    "zod",
    "4.6.7",
    "LICENSE",
    "3f1189b28e3866e0d979968d466b78f813f76827cfdca1fbb124cc0a5c8841f8"
  ]
];
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const lockBytes = await readFile(resolve(root, 'package-lock.json'));
assert.equal(hash(lockBytes), 'ee545467cff15882fe1bffc9bde8bdd02287da23ca9b9f36bf0558a24031f856', 'lock changed: review attribution');
const lock = JSON.parse(lockBytes.toString('utf8'));
const groups = new Map();
for (const [name, version, file, digest] of reviewed) {
  const relative = 'node_modules/' + name;
  assert.equal(lock.packages[relative]?.version, version, name + ' lock version');
  const dir = resolve(root, relative);
  const pkg = JSON.parse(await readFile(resolve(dir, 'package.json'), 'utf8'));
  assert.equal(pkg.name, name);
  assert.equal(pkg.version, version);
  const bytes = await readFile(resolve(dir, file));
  assert.equal(hash(bytes), digest, name + ' license changed');
  const entry = groups.get(digest) ?? { labels: [], text: bytes.toString('utf8') };
  entry.labels.push(name + '@' + version + ' / ' + file);
  groups.set(digest, entry);
}
// Exact upstream content-type 1.0.5 LICENSE, commit 6115a4064e4dfd9845241c3f89c233ee2423deeb.
const contentType = "(The MIT License)\n\nCopyright (c) 2015 Douglas Christopher Wilson\n\nPermission is hereby granted, free of charge, to any person obtaining\na copy of this software and associated documentation files (the\n'Software'), to deal in the Software without restriction, including\nwithout limitation the rights to use, copy, modify, merge, publish,\ndistribute, sublicense, and/or sell copies of the Software, and to\npermit persons to whom the Software is furnished to do so, subject to\nthe following conditions:\n\nThe above copyright notice and this permission notice shall be\nincluded in all copies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED 'AS IS', WITHOUT WARRANTY OF ANY KIND,\nEXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF\nMERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.\nIN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY\nCLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,\nTORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE\nSOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.\n";
const introduction = [
  'Third-party notices — Homelab MCP SDK probe',
  'MCP code is subject to the upstream contribution-dependent MIT / Apache-2.0 transition. Preserve the complete shipped combined license; metadata is not the sole authority.',
  'MCP Apps v2.1.0 source: https://github.com/modelcontextprotocol/ext-apps/tree/ea3e9d0e624a20bc1c51310292f09d9b8ed17161',
  'MCP TypeScript SDK v2.5.0 source: https://github.com/modelcontextprotocol/typescript-sdk/tree/afbf9de8303246c7af7a60fa5baa5c85be6e20db',
  'KaTeX CSS remains in the SDK styles; the pilot removes only unused external font-face declarations. @types/katex included conservatively, not asserted to be distributed code.',
  'The upstream Zod hostname regex source references https://stackoverflow.com/questions/106179/regular-expression-to-match-dns-hostname-or-ip-address . This source reference is retained; no Stack Overflow code has been added by Homelab MCP.',
  'Shared identical license texts are grouped by SHA-256 without changing their text.',
].join('\n\n');
const notices = introduction + '\n\n' + [...groups.values()].map(g=>g.labels.join('\n')+'\n\n'+g.text).join('\n\n') +
  '\n\ncontent-type@1.0.5 (embedded in MCP client; upstream lock)\nSource: https://github.com/jshttp/content-type/tree/6115a4064e4dfd9845241c3f89c233ee2423deeb\n\n' + contentType;
const escape = s => s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const original = await readFile(artifact);
assert.equal(hash(original), 'a57f949310f05e7436f56c6ff5b5f94705e6ae5be94774502538dbbed533d7fa', 'bundle changed: review attribution');
const html = original.toString('utf8');
assert.equal(html.split('</body>').length, 2);
assert.ok(!html.includes('id="homelab-third-party-notices"'));
const section = '<details id="homelab-third-party-notices" class="build-info"><summary>Licenties van derden</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere">'+escape(notices)+'</pre></details>\n';
const result = html.replace('</body>', section+'</body>');
assert.equal(result.replace(section,''), html, 'only native details added');
await writeFile(artifact, result, 'utf8');
console.log(JSON.stringify({packages:reviewed.length,distinctTexts:groups.size+1,noticeBytes:Buffer.byteLength(notices),bytes:Buffer.byteLength(result),sha256:hash(result)}));
