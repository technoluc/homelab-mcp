import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createController, confirmed, safeContext } from './controller.mjs';
const good = { structuredContent: { authenticated: true, service: 'Homelab MCP' } };
function fixture(overrides = {}) {
  const states = [], calls = [];
  const app = {
    connect: async () => {}, getHostContext: () => ({ theme: 'dark', availableDisplayModes: ['inline'] }),
    callServerTool: async (...args) => { calls.push(args); return good; },
    requestDisplayMode: async () => ({ mode: 'inline' }), close: async () => {}, ...overrides,
  };
  const controller = createController(app, state => states.push(state));
  return { app, controller, calls, states, latest: () => states.at(-1) };
}
test('requires exact structured auth evidence', () => {
  assert.equal(confirmed(good), true);
  for (const value of [null, {}, { ...good, isError: true }, { authenticated: true }, { structuredContent: { authenticated: 'true', service: 'Homelab MCP' } }]) assert.equal(confirmed(value), false);
});
test('sanitizes context', () => {
  assert.deepEqual(safeContext({ theme: 'evil', safeAreaInsets: { top: 1000, right: -1 }, availableDisplayModes: 'fullscreen' }), { theme: null, modes: [], mode: null, safe: { top: 96, right: 0, bottom: 0, left: 0 } });
});
test('read-only trusted single call after init', async () => {
  const f = fixture(); await f.controller.check(true); await f.controller.start(); await f.controller.check(false);
  await Promise.all([f.controller.check(true), f.controller.check(true)]);
  assert.deepEqual(f.calls, [[{ name: 'auth_check', arguments: {} }, { timeout: 8000 }]]);
  assert.equal(f.latest().phase, 'confirmed');
});
test('initial tool result does not confirm auth', async () => {
  const f = fixture(); await f.controller.start(); f.app.ontoolresult(good); assert.equal(f.latest().phase, 'ready');
});
test('init failure prevents call', async () => {
  const f = fixture({ connect: async () => { throw Error('private'); } }); await f.controller.start(); await f.controller.check(true); assert.equal(f.latest().phase, 'unavailable'); assert.equal(f.calls.length, 0);
});
test('failed call never replays automatically', async () => {
  let n = 0; const f = fixture({ callServerTool: async () => { n++; throw Error('private'); } }); await f.controller.start(); await f.controller.check(true); assert.equal(n, 1); assert.equal(f.latest().phase, 'failed');
});
test('teardown ignores late result and disables subsequent calls', async () => {
  let release; const f = fixture({ callServerTool: () => new Promise(resolve => { release = resolve; }) }); await f.controller.start(); const pending = f.controller.check(true); assert.deepEqual(f.app.onteardown(), {}); release(good); await pending; await f.controller.check(true); assert.equal(f.latest().phase, 'closed');
});
test('mode gated on advertised host capability, use actual result', async () => {
  const calls = []; let ctx = { theme: 'light', availableDisplayModes: ['inline', 'fullscreen'], displayMode: 'inline' };
  const f = fixture({ getHostContext: () => ctx, requestDisplayMode: async arg => { calls.push(arg); return { mode: 'inline' }; } }); await f.controller.start(); await f.controller.display('pip', true); await f.controller.display('fullscreen', false); await f.controller.display('fullscreen', true); assert.deepEqual(calls, [{ mode: 'fullscreen' }]); assert.equal(f.latest().context.mode, 'inline');
  ctx = { ...ctx, theme: 'dark' }; f.app.onhostcontextchanged(ctx); assert.equal(f.latest().context.theme, 'dark');
});
