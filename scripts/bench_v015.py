#!/usr/bin/env python3
"""Reproducible local benchmark for the v0.15 candidate (no network, fictional fixture).

What it measures, and what it does not:

* ``reads``: wall time of ``server_status`` and ``coolify_service_status`` through the
  real FastMCP tool path, with every SSH/Coolify read replaced by a fixed synthetic
  latency (``--latency-ms``). It runs the same calls with ``read_parallel`` forced
  sequential, and checks that both modes return identical results. This isolates the
  E2 mechanism. It is NOT a live latency gain: real reads vary, share one SSH host
  and contend for the job database. Live acceptance stays ``performance_summary``
  before/after on one deployment (docs/design/v0.15-efficiency.md, E2).
* ``jobs``: bytes of ``job_progress`` and ``job_wait`` results for a synthetic finished
  job (log tail repeated in ``result.output``, three output runs), ``detail='full'``
  versus ``'compact'`` (E3). Shape-only: live jobs differ in size.
* ``catalog``: bytes of the model-visible tool catalog (names, descriptions,
  input/output schemas, annotations) as served to a text client, the E3 baseline.

Usage (from the repository root, with the runtime dependencies installed):

    HOMELAB_CONFIG=tests/fixtures/homelab.json python scripts/bench_v015.py --json out.json

The output records the parameters, Python version and CPU count so a run can be
repeated. Compare runs only on the same machine and parameters.
"""
import argparse
import asyncio
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Synthetic, CI-equivalent settings only (see .github/workflows/ci.yml). No real endpoints.
SYNTHETIC_ENV = {
    'PUBLIC_URL': 'https://mcp.example.invalid', 'OIDC_ISSUER': 'https://id.example.invalid/',
    'OIDC_JWKS_URI': 'https://id.example.invalid/jwks', 'OIDC_AUTH_URL': 'https://id.example.invalid/authorize',
    'OIDC_TOKEN_URL': 'https://id.example.invalid/token', 'OIDC_CLIENT_ID': 'bench', 'OIDC_CLIENT_SECRET': 'bench-placeholder',
    'OIDC_OWNER_SUB': 'bench-owner', 'MCP_JWT_SIGNING_KEY': '0' * 64,  # gitleaks:allow (synthetic benchmark value)
}
UUID = 'abcdefghijklmnopqrstuvwx'


def pct(values, q):
    s = sorted(values)
    return s[min(len(s) - 1, int(round(q * (len(s) - 1))))]


def summary(ms):
    return {'n': len(ms), 'p50_ms': round(statistics.median(ms), 1), 'p95_ms': round(pct(ms, 0.95), 1),
            'min_ms': round(min(ms), 1), 'max_ms': round(max(ms), 1)}


async def bench_reads(server, latency, iterations):
    delay = latency / 1000.0

    def run(host, argv, **kw):
        time.sleep(delay)
        return {'exit_code': 0, 'output': 'synthetic ' + ' '.join(argv), 'truncated': False}

    def clock(host):
        time.sleep(delay)
        return {'utc': 1700000000, 'host': host}

    def service(u):
        time.sleep(delay)
        return {'uuid': u, 'name': 'synthetic'}

    def snapshot(h, u):
        time.sleep(delay)
        return [{'host': h, 'uuid': u, 'state': 'running'}]

    def sequential(calls, max_workers=4):
        return {k: fn() for k, fn in calls.items()}

    from fastmcp import Client
    from mcp.types import Implementation
    cases = {'server_status': {'host': 'node-a'}, 'coolify_service_status': {'host': 'paas-1', 'service_uuid': UUID}}
    out = {}
    with patch.object(server, 'run', side_effect=run), patch.object(server.diagnostics, 'host_clock', side_effect=clock), \
            patch.object(server.coolify_ops, 'service', side_effect=service), \
            patch.object(server.coolify_ops, 'snapshot', side_effect=snapshot):
        async with Client(server.mcp, client_info=Implementation(name='claude-code', version='0.0.0-bench')) as client:
            for tool, args in cases.items():
                results, times = {}, {}
                for mode in ('parallel', 'sequential'):
                    ctx = patch.object(server.diagnostics, 'read_parallel', side_effect=sequential) if mode == 'sequential' else None
                    if ctx: ctx.start()
                    try:
                        await client.call_tool(tool, args)  # warm-up, not counted
                        ms = []
                        for _ in range(iterations):
                            t = time.perf_counter()
                            r = await client.call_tool(tool, args)
                            ms.append((time.perf_counter() - t) * 1000)
                        results[mode], times[mode] = r.structured_content, summary(ms)
                    finally:
                        if ctx: ctx.stop()
                out[tool] = {**times, 'identical_results': results['parallel'] == results['sequential'],
                             'synthetic_reads': 4 if tool == 'server_status' else 2}
    return out


async def bench_catalog(server):
    from fastmcp import Client
    from mcp.types import Implementation
    async with Client(server.mcp, client_info=Implementation(name='codex', version='0.0.0-bench')) as client:
        tools = await client.list_tools()
    parts = {'names': 0, 'descriptions': 0, 'input_schemas': 0, 'output_schemas': 0, 'annotations': 0}
    for t in tools:
        parts['names'] += len(t.name.encode())
        parts['descriptions'] += len((t.description or '').encode())
        parts['input_schemas'] += len(json.dumps(t.input_schema, sort_keys=True, separators=(',', ':')).encode())
        parts['output_schemas'] += len(json.dumps(t.output_schema, sort_keys=True, separators=(',', ':')).encode()) if t.output_schema else 0
        parts['annotations'] += len(json.dumps(t.annotations.model_dump(exclude_none=True), sort_keys=True).encode()) if t.annotations else 0
    largest = sorted(((len((t.description or '').encode()) + len(json.dumps(t.input_schema).encode()), t.name) for t in tools), reverse=True)[:10]
    return {'tools': len(tools), 'bytes': {**parts, 'total': sum(parts.values())},
            'largest_description_plus_input_schema': [{'tool': n, 'bytes': b} for b, n in largest]}


def synthetic_job(lines):
    """A finished routine job shaped like core.job_status: bounded log tail repeated in result.output,
    three stored output runs. Fictional values only."""
    log = ''.join(f'synthetic step {i}: ok\n' for i in range(lines))
    run = lambda i: {'run_id': f'run{i:029d}', 'job_id': 'J' * 32, 'state': 'complete', 'started': 1700000000 + i,
                     'finished': 1700000010 + i, 'stored_bytes': len(log), 'available_bytes': len(log), 'sanitized': True,
                     'format': 'utf8_text', 'streams': 'stdout_stderr_merged', 'truncated': False}
    return {'id': 'J' * 32, 'host': 'node-a', 'action': 'routine_volume_backup', 'state': 'succeeded', 'stage': 'succeeded',
            'details': {'authorization': {'basis': 'routine_policy'}}, 'logs': log, 'updated': 1700000020,
            'result': {'exit_code': 0, 'output': log, 'truncated': False}, 'expires': 1700003600,
            'report': {'state': 'not_requested', 'automatic': {'applies': False, 'reason': 'job_wait_path'}},
            'output_runs': [run(i) for i in range(3)]}


async def bench_jobs(server, lines):
    """E3: bytes of job_progress / job_wait results, detail full versus compact, through the real tool path."""
    from fastmcp import Client
    from mcp.types import Implementation
    job = synthetic_job(lines)
    out = {}
    with patch.object(server, 'job_status', return_value=job):
        async with Client(server.mcp, client_info=Implementation(name='claude-code', version='0.0.0-bench')) as client:
            for tool, extra in (('job_progress', {}), ('job_wait', {'timeout': 1})):
                sizes = {}
                for detail in ('full', 'compact'):
                    r = await client.call_tool(tool, {'action_id': job['id'], 'detail': detail, **extra})
                    sizes[detail] = len(json.dumps(r.structured_content, sort_keys=True, separators=(',', ':')).encode())
                sizes['reduction_pct'] = round(100 * (1 - sizes['compact'] / sizes['full']), 1)
                out[tool] = sizes
    return {'log_lines': lines, **out}


async def main(args):
    for k, v in SYNTHETIC_ENV.items():
        os.environ.setdefault(k, v)
    os.environ.setdefault('HOMELAB_CONFIG', str(ROOT / 'tests' / 'fixtures' / 'homelab.json'))
    import tempfile
    os.environ['XDG_DATA_HOME'] = tempfile.mkdtemp(prefix='bench-v015-')
    import core
    core.DATA = Path(os.environ['XDG_DATA_HOME'])
    import server
    report = {'parameters': {'latency_ms': args.latency_ms, 'iterations': args.iterations},
              'environment': {'python': platform.python_version(), 'cpus': os.cpu_count(), 'platform': platform.system()},
              'note': 'Synthetic latency on the fictional fixture: shows the mechanism, not a live gain.'}
    if 'reads' in args.only:
        report['reads'] = await bench_reads(server, args.latency_ms, args.iterations)
    if 'catalog' in args.only:
        report['catalog'] = await bench_catalog(server)
    if 'jobs' in args.only:
        report['jobs'] = [await bench_jobs(server, n) for n in (5, 50, 200)]
    text = json.dumps(report, indent=2)
    print(text)
    if args.json:
        Path(args.json).write_text(text + '\n')
    ok = all(v['identical_results'] for v in report.get('reads', {}).values())
    return 0 if ok else 1


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--latency-ms', type=float, default=200.0)
    ap.add_argument('--iterations', type=int, default=15)
    ap.add_argument('--only', nargs='+', choices=('reads', 'catalog', 'jobs'), default=['reads', 'catalog', 'jobs'])
    ap.add_argument('--json')
    a = ap.parse_args()
    if a.iterations < 1 or a.latency_ms < 0:
        ap.error('iterations >= 1 and latency >= 0')
    sys.exit(asyncio.run(main(a)))
