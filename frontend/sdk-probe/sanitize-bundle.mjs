// The pilot renders no math. Keep the official UI styling but omit its unused
// CDN-hosted KaTeX font faces; never expand the resource CSP for them.
import { readFile, writeFile } from 'node:fs/promises';
import assert from 'node:assert/strict';

const path = process.argv[2] ?? new URL('./dist/index.html', import.meta.url);
const html = await readFile(path, 'utf8');
let removed = 0;
let styles = 0;
const output = html.replace(/(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi, (_, open, css, close) => {
  styles++;
  const clean = css.replace(/@font-face\s*\{[^{}]*\}/gi, face => {
    // Match only the pinned SDK's KaTeX CDN URL and family. Any other URL
    // remains and fails below; never strip arbitrary third-party styling.
    if (!/\bfont-family\s*:\s*KaTeX_[A-Za-z0-9]+\s*;/i.test(face) ||
        !/\bsrc\s*:\s*url\(https:\/\/cdn\.openai\.com\/common\/fonts\/katex\/KaTeX_[A-Za-z0-9]+-[A-Za-z]+\.woff2\)\s*format\("woff2"\)\s*\}$/i.test(face)) return face;
    removed++;
    return '';
  });
  assert.doesNotMatch(clean, /\burl\s*\(|@import\b/i, 'pilot CSS must be asset-free');
  return open + clean + close;
});
assert.ok(styles > 0, 'expected inline SDK styles');
console.log(`Removed ${removed} unused KaTeX CDN font faces; inline CSS contains no asset URL.`);
await writeFile(path, output);
