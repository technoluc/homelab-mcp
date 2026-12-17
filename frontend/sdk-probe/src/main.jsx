import './styles.css';
import React from 'react';
import { createRoot } from 'react-dom/client';
import { Badge } from '@openai/apps-sdk-ui/components/Badge';
import { Button } from '@openai/apps-sdk-ui/components/Button';
import { App, applyDocumentTheme } from '@modelcontextprotocol/ext-apps';
import { createController, safeContext } from '../controller.mjs';

const labels = {
  connecting: 'Hostverbinding initialiseren…',
  ready: 'Hostbridge verbonden; callback nog niet getest.',
  checking: 'Read-only verbinding testen…',
  confirmed: 'MCP-authenticatie bevestigd.',
  failed: 'Toolaanroep niet bevestigd.',
  unavailable: 'Hostbridge niet beschikbaar.',
  closed: 'Hostverbinding gesloten.',
};
const modeLabels = { inline: 'Inline', fullscreen: 'Volledig scherm', pip: 'Picture-in-picture' };
const root = createRoot(document.getElementById('root'));
const app = new App({ name: 'Homelab SDK probe', version: '0.1.0' },
  { availableDisplayModes: ['inline', 'fullscreen', 'pip'] }, { autoResize: true });
function Probe({ state }) {
  const { phase, context } = state;
  const canCheck = ['ready', 'confirmed', 'failed'].includes(phase);
  const modes = context.modes.filter(mode => mode !== context.mode);
  return (
    <main className="probe">
      <section aria-labelledby="probe-title" className="rounded-2xl border border-default bg-surface p-4">
        <header className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <h1 id="probe-title" className="heading-lg">Homelab MCP</h1>
            <p className="text-sm text-secondary">SDK-verbindingstest</p>
          </div>
          <Badge color="secondary">Read-only</Badge>
        </header>
        <p role="status" aria-live="polite" className="mt-4 text-sm break-words">{labels[phase]}</p>
        <dl className="mt-4 grid grid-cols-[auto_1fr] gap-2 text-sm border-t border-subtle pt-3">
          <dt className="text-secondary">Hostbridge</dt><dd className="text-right">MCP Apps SDK</dd>
          <dt className="text-secondary">Weergave</dt><dd className="text-right">{modeLabels[context.mode] ?? 'Niet gemeld'}</dd>
        </dl>
        <div className="mt-4">
          <Button block color="primary" disabled={!canCheck} onClick={e => controller.check(e.nativeEvent.isTrusted)}>Test verbinding</Button>
        </div>
        {canCheck && modes.length > 0 && <div className="mt-2 flex flex-wrap gap-2" aria-label="Beschikbare weergavemodi">
          {modes.map(mode => <Button key={mode} color="secondary" variant="soft" onClick={e => controller.display(mode, e.nativeEvent.isTrusted)}>{modeLabels[mode]}</Button>)}
        </div>}
        {state.displayError && <p role="status" className="mt-2 text-sm">Weergavewisseling niet bevestigd.</p>}
        <p className="text-xs text-secondary mt-3">Geen SSH, goedkeuring of wijziging.</p>
      </section>
    </main>
  );
}
function publish(state) {
  const ctx = state.context;
  if (ctx.theme) applyDocumentTheme(ctx.theme);
  for (const [side, value] of Object.entries(ctx.safe)) document.documentElement.style.setProperty('--safe-' + side, value + 'px');
  root.render(<Probe state={state} />);
}
const controller = createController(app, publish);
publish({ phase: 'connecting', displayError: false, context: safeContext(null) });
window.addEventListener('pagehide', () => { void controller.dispose().catch(() => {}); }, { once: true });
void controller.start();
