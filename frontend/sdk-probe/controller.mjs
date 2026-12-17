// Read-only state machine. The transport is supplied by the official MCP Apps SDK.
export const MODES = ['inline', 'fullscreen', 'pip'];
export const TIMEOUT = 8000;

export function confirmed(result) {
  const data = result?.structuredContent;
  return result?.isError !== true && data?.authenticated === true &&
    data?.service === 'Homelab MCP';
}

export function safeContext(context) {
  const safe = {};
  for (const side of ['top', 'right', 'bottom', 'left']) {
    const n = context?.safeAreaInsets?.[side];
    safe[side] = Number.isFinite(n) ? Math.min(96, Math.max(0, n)) : 0;
  }
  return {
    theme: ['light', 'dark'].includes(context?.theme) ? context.theme : null,
    modes: MODES.filter(mode => Array.isArray(context?.availableDisplayModes) && context.availableDisplayModes.includes(mode)),
    mode: MODES.includes(context?.displayMode) ? context.displayMode : null,
    safe,
  };
}

export function createController(app, publish) {
  let closed = false, started = false, ready = false, busy = false;
  let modeBusy = false, context = {};
  let state = { phase: 'connecting', displayError: false, context: safeContext(null) };
  const update = patch => { state = { ...state, ...patch }; publish(state); };
  const hostContext = () => {
    if (closed) return;
    context = { ...context, ...app.getHostContext() };
    update({ context: safeContext(context) });
  };
  const stop = () => {
    if (closed) return;
    closed = true; ready = false;
    update({ phase: 'closed', displayError: false });
  };
  app.onhostcontextchanged = hostContext;
  app.onteardown = () => { stop(); return {}; };
  app.onclose = stop;
  app.ontoolresult = () => {}; // Initial probe result is not callback authentication evidence.
  return {
    async start() {
      if (started || closed) return;
      started = true;
      try {
        await app.connect(undefined, { timeout: TIMEOUT });
        if (closed) return;
        ready = true; hostContext(); update({ phase: 'ready' });
      } catch { if (!closed) update({ phase: 'unavailable' }); }
    },
    async check(trusted) {
      if (!trusted || !ready || busy || closed) return;
      busy = true; update({ phase: 'checking' });
      try {
        const result = await app.callServerTool({ name: 'auth_check', arguments: {} }, { timeout: TIMEOUT });
        if (!closed) update({ phase: confirmed(result) ? 'confirmed' : 'failed' });
      } catch { if (!closed) update({ phase: 'failed' }); }
      finally { busy = false; }
    },
    async display(mode, trusted) {
      if (!trusted || !ready || closed || modeBusy || !state.context.modes.includes(mode)) return;
      modeBusy = true; update({ displayError: false });
      try {
        const result = await app.requestDisplayMode({ mode }, { timeout: TIMEOUT });
        if (!closed && MODES.includes(result?.mode)) {
          context = { ...context, displayMode: result.mode };
          update({ context: safeContext(context) });
        }
      } catch { if (!closed) update({ displayError: true }); }
      finally { modeBusy = false; }
    },
    async dispose() { stop(); await app.close(); },
  };
}
