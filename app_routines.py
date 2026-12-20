"""Risk-based application routines that run WITHOUT an approval card.

Policy: approval follows the risk of the act, not the
tool. Backups, backup verification, isolated restore tests, data baselines and
post-deployment data-retention checks are additive or read-only, so they run
directly. The server, not the agent, enforces the boundary:

* the target is an existing Coolify application or service on a managed host,
  resolved by UUID on the controller; no caller paths, commands or programs;
* one fixed host program (below) runs with the configured sudo; it reads live
  data and only ever creates NEW files under the backup root
  (O_EXCL, never overwrite) plus its own temporary restore-test directory,
  which it removes again;
* databases are dumped through the database's own CLI inside its container;
  SQLite files get a consistent copy through the SQLite backup API.

Restoring over live data, deleting backups and anything else stays behind the
human approval card.
"""
import json
import os
import re
import secrets
import time

import core

KIND = "app_routine"
MODES = ("backup", "verify", "baseline")
UUID = re.compile(r"[a-z0-9]{20,40}\Z")
ID = re.compile(r"[A-Za-z0-9_-]{32}\Z")
DEFAULT_ROOT = "/var/backups/homelab-mcp"
TIMEOUT = 1800

PROGRAM = r'''import hashlib, json, os, re, shutil, sqlite3, stat, subprocess, sys, tarfile, tempfile, time
args = json.loads(sys.argv[1])
mode, app, root, rid = args['mode'], args['app'], args['root'], args['id']
DENY = ('/', '/etc', '/root', '/home', '/proc', '/sys', '/dev', '/run', '/var/run', '/boot', '/usr', '/bin', '/sbin', '/lib', '/var/lib/docker')
MAX_FILES = 200000
out = {'mode': mode, 'app': app, 'phase': 'discover'}

def sh(cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, **kw).stdout

def containers():
    ids = sh(['docker', 'ps', '-a', '--no-trunc', '--filter', 'name=' + app, '--format', '{{.ID}}']).decode().split()
    result = []
    for cid in ids[:32]:
        info = json.loads(sh(['docker', 'inspect', '--type', 'container', cid]))[0]
        if app not in info['Name']:
            continue
        env = {}
        for item in info['Config'].get('Env') or []:
            k, _, v = item.partition('=')
            env[k] = v
        mounts = []
        for m in info.get('Mounts') or []:
            src = m.get('Source') or ''
            if m.get('Type') == 'volume' and m.get('Name') and m.get('Driver', 'local') == 'local':
                mounts.append({'type': 'volume', 'name': m['Name'], 'source': src, 'destination': m.get('Destination')})
            elif m.get('Type') == 'bind' and os.path.isabs(src) and os.path.realpath(src) == src and not any(src == d or (d != '/' and src.startswith(d + '/') and d in ('/proc', '/sys', '/dev', '/run', '/var/run', '/etc', '/boot')) for d in DENY) and os.path.isdir(src):
                mounts.append({'type': 'bind', 'name': None, 'source': src, 'destination': m.get('Destination')})
        image = info['Config'].get('Image') or ''
        engine = next((e for e, pat in (('postgres', r'(^|/)(postgres|postgis|timescale)'), ('mysql', r'(^|/)(mysql|mariadb|percona)'), ('mongo', r'(^|/)mongo')) if re.search(pat, image.split('@')[0])), None)
        result.append({'id': cid, 'name': info['Name'].lstrip('/'), 'image': image, 'state': info['State']['Status'], 'engine': engine, 'mounts': mounts, '_env': env})
    return result

def is_sqlite(path):
    try:
        with open(path, 'rb') as f:
            return f.read(16) == b'SQLite format 3\x00'
    except OSError:
        return False

def walk(source):
    files = total = 0
    sqlite_files = []
    for base, dirs, names in os.walk(source, followlinks=False):
        for n in names:
            p = os.path.join(base, n)
            try:
                s = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISREG(s.st_mode):
                files += 1; total += s.st_size
                if (n.endswith(('.db', '.sqlite', '.sqlite3', '.db3')) or s.st_size >= 512) and len(sqlite_files) < 32 and s.st_size < 8 << 30 and is_sqlite(p):
                    sqlite_files.append(p)
            if files > MAX_FILES:
                return files, total, sqlite_files, True
    return files, total, sqlite_files, False

def sqlite_counts(path):
    con = sqlite3.connect('file:' + path + '?mode=ro', uri=True, timeout=10)
    try:
        tables = [r[0] for r in con.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%' order by name")]
        return {t: con.execute('select count(*) from "' + t.replace('"', '""') + '"').fetchone()[0] for t in tables[:500]}
    finally:
        con.close()

def db_exec(c, script, **env):
    cmd = ['docker', 'exec']
    for k, v in env.items():
        cmd += ['-e', k + '=' + v]
    return sh(cmd + [c['id'], 'sh', '-c', script])

PG_COUNTS = "select table_schema||'.'||table_name, (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text from information_schema.tables where table_schema not in ('pg_catalog','information_schema') and table_type='BASE TABLE' order by 1"

def db_counts(c):
    if c['engine'] == 'postgres':
        dbs = db_exec(c, 'psql -U "${POSTGRES_USER:-postgres}" -d postgres -At -c "select datname from pg_database where not datistemplate and datallowconn"').decode().split()
        res = {}
        for d in dbs[:32]:
            rows = db_exec(c, 'psql -U "${POSTGRES_USER:-postgres}" -d "$MCP_DB" -At -F "|" -c "$MCP_Q"', MCP_DB=d, MCP_Q=PG_COUNTS).decode()
            res[d] = {r.split('|')[0]: int(r.split('|')[1]) for r in rows.splitlines() if '|' in r}
        return res, 'exact'
    if c['engine'] == 'mysql':
        rows = db_exec(c, 'mysql -uroot -p"${MYSQL_ROOT_PASSWORD:-$MARIADB_ROOT_PASSWORD}" -N -B -e "select concat(table_schema,\'.\',table_name), table_rows from information_schema.tables where table_schema not in (\'mysql\',\'sys\',\'performance_schema\',\'information_schema\')"').decode()
        return {'all': {r.split('\t')[0]: int(r.split('\t')[1] or 0) for r in rows.splitlines() if '\t' in r}}, 'approximate'
    return None, None

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()

def need_space(path, needed):
    free = shutil.disk_usage(path).free
    if free < needed:
        raise RuntimeError('insufficient free space under the backup root: need ~%d MB, free %d MB' % (needed >> 20, free >> 20))

def new_file(dest, name):
    return os.open(os.path.join(dest, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)

def measure(cs):
    data = []
    for c in cs:
        entry = {'container': c['name'], 'engine': c['engine'], 'state': c['state'], 'mounts': []}
        for m in c['mounts']:
            files, total, sqlites, limited = walk(m['source'])
            mm = {'type': m['type'], 'name': m['name'] or m['destination'], 'files': files, 'bytes': total, 'limited': limited, 'sqlite': {}}
            for p in sqlites:
                try:
                    mm['sqlite'][os.path.relpath(p, m['source'])] = sqlite_counts(p)
                except Exception as e:
                    mm['sqlite'][os.path.relpath(p, m['source'])] = {'_error': type(e).__name__}
            entry['mounts'].append(mm)
        if c['engine'] and c['state'] == 'running':
            try:
                entry['tables'], entry['count_kind'] = db_counts(c)
            except Exception as e:
                entry['tables_error'] = type(e).__name__
        data.append(entry)
    return data

try:
    if not re.fullmatch(r'[a-z0-9]{20,40}', app) or not re.fullmatch(r'[A-Za-z0-9_-]{32}', rid) or not os.path.isabs(root) or root in DENY:
        raise ValueError('scope')
    cs = containers()
    if not cs:
        raise LookupError('no containers for this application')
    out['containers'] = [{k: v for k, v in c.items() if k not in ('_env',)} for c in cs]
    if mode == 'baseline':
        out['phase'] = 'measure'
        out['measurement'] = measure(cs)
    elif mode == 'backup':
        out['phase'] = 'prepare'
        os.makedirs(root, mode=0o700, exist_ok=True)
        if os.path.realpath(root) != root:
            raise ValueError('backup root not canonical')
        appdir = os.path.join(root, app)
        os.makedirs(appdir, mode=0o700, exist_ok=True)
        planned = sum(walk(m['source'])[1] for c in cs for m in c['mounts']
                      if os.path.commonpath([m['source'], root]) not in (m['source'], root))
        need_space(appdir, planned + planned // 5 + (256 << 20))
        dest = os.path.join(appdir, time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + rid[:8])
        os.mkdir(dest, 0o700)
        out['directory'] = dest
        items = []
        for c in cs:
            for i, m in enumerate(c['mounts']):
                if os.path.commonpath([m['source'], root]) in (m['source'], root):
                    continue
                out['phase'] = 'archive'
                label = re.sub(r'[^A-Za-z0-9_.-]', '_', (m['name'] or m['destination'] or str(i)))[:80]
                name = 'mount-' + re.sub(r'[^A-Za-z0-9_.-]', '_', c['name'])[:60] + '-' + label + '.tar.gz'
                fd = new_file(dest, name)
                with os.fdopen(fd, 'wb') as f:
                    subprocess.run(['tar', '--numeric-owner', '-czf', '-', '-C', m['source'], '.'], stdout=f, stderr=subprocess.DEVNULL, check=False)
                    f.flush(); os.fsync(f.fileno())
                files, total, sqlites, _ = walk(m['source'])
                archive = {'file': name, 'kind': 'mount_archive', 'container': c['name'], 'mount': m['name'] or m['destination'], 'source_files': files, 'source_bytes': total, 'consistency': 'live_not_quiesced'}
                items.append(archive)
                skipped = 0
                for p in sqlites:
                    out['phase'] = 'sqlite_copy'
                    rel = os.path.relpath(p, m['source'])
                    if any(re.fullmatch(r'(?i)backups?', part) for part in rel.split(os.sep)[:-1]):
                        skipped += 1  # the app's own backup files: already inside the archive
                        continue
                    sname = 'sqlite-' + re.sub(r'[^A-Za-z0-9_.-]', '_', c['name'])[:40] + '-' + re.sub(r'[^A-Za-z0-9_.-]', '_', rel)[:80] + '.sqlite'
                    os.close(new_file(dest, sname))
                    src = sqlite3.connect('file:' + p + '?mode=ro', uri=True, timeout=30)
                    dst = sqlite3.connect(os.path.join(dest, sname))
                    try:
                        src.backup(dst)
                    finally:
                        dst.close(); src.close()
                    items.append({'file': sname, 'kind': 'sqlite_copy', 'container': c['name'], 'source': rel, 'consistency': 'sqlite_backup_api'})
                if skipped:
                    archive['sqlite_in_backup_dirs_not_copied'] = skipped
            if c['engine'] and c['state'] == 'running':
                out['phase'] = 'db_dump'
                script = {'postgres': 'pg_dumpall -U "${POSTGRES_USER:-postgres}"',
                          'mysql': 'exec mysqldump --all-databases --single-transaction --routines -uroot -p"${MYSQL_ROOT_PASSWORD:-$MARIADB_ROOT_PASSWORD}"',
                          'mongo': 'mongodump --archive'}[c['engine']]
                name = 'db-' + re.sub(r'[^A-Za-z0-9_.-]', '_', c['name'])[:60] + '-' + c['engine'] + '.dump.gz'
                fd = new_file(dest, name)
                with os.fdopen(fd, 'wb') as f:
                    dump = subprocess.Popen(['docker', 'exec', c['id'], 'sh', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                    gz = subprocess.run(['gzip', '-c'], stdin=dump.stdout, stdout=f, check=True)
                    dump.stdout.close()
                    if dump.wait() != 0:
                        raise RuntimeError('database dump failed for ' + c['name'])
                    f.flush(); os.fsync(f.fileno())
                items.append({'file': name, 'kind': 'db_dump', 'container': c['name'], 'engine': c['engine'], 'consistency': 'database_native_dump'})
        out['phase'] = 'hash'
        for it in items:
            p = os.path.join(dest, it['file'])
            it['bytes'] = os.path.getsize(p); it['sha256'] = sha(p)
            if it['file'].endswith('.gz'):
                with open(p, 'rb') as f:
                    subprocess.run(['gzip', '-t'], stdin=f, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        if not items:
            raise LookupError('nothing to back up (no volumes, bind data or database)')
        fd = new_file(dest, 'manifest.json')
        with os.fdopen(fd, 'w') as f:
            json.dump({'app': app, 'id': rid, 'items': items}, f, indent=1)
        out['items'] = items
        out['measurement'] = measure(cs)
    elif mode == 'verify':
        dest = args['directory']
        if not dest.startswith(os.path.join(root, app) + '/') or os.path.realpath(dest) != dest:
            raise ValueError('backup directory outside root')
        results = []
        scratch = None
        try:
            if args.get('restore_test'):
                base = os.path.join(root, '.restore-tests')
                os.makedirs(base, mode=0o700, exist_ok=True)
                planned = sum(int(it.get('source_bytes') or 0) for it in args['items'] if it.get('kind') == 'mount_archive')
                need_space(base, planned + planned // 5 + (256 << 20))
                scratch = tempfile.mkdtemp(prefix=rid[:8] + '-', dir=base)
            for it in args['items']:
                out['phase'] = 'verify:' + it['file']
                p = os.path.join(dest, it['file'])
                r = {'file': it['file'], 'present': os.path.isfile(p) and not os.path.islink(p)}
                if r['present']:
                    r['bytes_match'] = os.path.getsize(p) == it['bytes']
                    r['sha256_match'] = sha(p) == it['sha256']
                    if p.endswith('.tar.gz'):
                        with open(p, 'rb') as f:
                            r['gzip_ok'] = subprocess.run(['gzip', '-t'], stdin=f, stderr=subprocess.DEVNULL).returncode == 0
                        if scratch:
                            target = tempfile.mkdtemp(dir=scratch)
                            with tarfile.open(p, 'r:gz') as t:
                                members = [m for m in t.getmembers() if m.isfile() or m.isdir()]
                                try:
                                    t.extractall(target, members=members, filter='data')
                                except TypeError:
                                    t.extractall(target, members=members)
                            files, total, _, _ = walk(target)
                            r['restore_test'] = {'files': files, 'bytes': total, 'source_files_at_backup': it.get('source_files')}
                            r['restore_files_match'] = it.get('source_files') is None or files == it['source_files']
                            shutil.rmtree(target)
                    elif p.endswith('.dump.gz'):
                        with open(p, 'rb') as f:
                            r['gzip_ok'] = subprocess.run(['gzip', '-t'], stdin=f, stderr=subprocess.DEVNULL).returncode == 0
                    elif p.endswith('.sqlite'):
                        con = sqlite3.connect('file:' + p + '?mode=ro', uri=True)
                        try:
                            r['integrity'] = con.execute('pragma integrity_check').fetchone()[0]
                        finally:
                            con.close()
                results.append(r)
        finally:
            if scratch:
                shutil.rmtree(scratch, ignore_errors=True)
                out['restore_scratch_removed'] = not os.path.exists(scratch)
        out['results'] = results
    else:
        raise ValueError('mode')
    out['phase'] = 'done'
    out['ok'] = True
    print(json.dumps(out))
except Exception as exc:
    out['ok'] = False
    out['error'] = type(exc).__name__
    out['detail'] = str(exc)[:200] if isinstance(exc, (LookupError, RuntimeError)) else None
    print(json.dumps(out))
    sys.exit(1)
'''


def tables(db):
    db.execute("CREATE TABLE IF NOT EXISTS app_routines (id TEXT PRIMARY KEY, app TEXT NOT NULL, host TEXT NOT NULL, mode TEXT NOT NULL, "
               "label TEXT, created INTEGER NOT NULL, source TEXT, result TEXT)")


def backup_root(host):
    raw = os.getenv("HOMELAB_BACKUP_ROOTS", "")
    roots = json.loads(raw) if raw else {}
    root = roots.get(host, DEFAULT_ROOT) if isinstance(roots, dict) else DEFAULT_ROOT
    if not isinstance(root, str) or not root.startswith("/") or root.rstrip("/") != root or ".." in root.split("/") or len(root) > 200:
        raise ValueError("Invalid backup root for " + host)
    return root


def resolve(app_uuid):
    """Coolify application or service UUID -> (host, name, kind). Fixed controller read."""
    if not isinstance(app_uuid, str) or not UUID.fullmatch(app_uuid):
        raise ValueError("Use the Coolify application or service UUID")
    import batch_ops
    rows = _inventory()
    match = [r for r in rows if r.get("uuid") == app_uuid]
    if len(match) != 1:
        raise ValueError("Unknown Coolify application or service")
    hosts = [h for h, u in batch_ops.COOLIFY_SERVERS.items() if u == match[0].get("server_uuid") and core.managed_host(h)]
    if len(hosts) != 1:
        raise ValueError("The application's server is not a managed host")
    if batch_ops.COOLIFY_SERVERS.confirm(hosts[0]) != match[0].get("server_uuid"):
        raise ValueError("The application's server is not a managed host")
    return hosts[0], str(match[0].get("name"))[:200], match[0]["kind"]


def _inventory():
    import coolify_deployments
    import coolify_ops
    rows = [dict(r, kind="application") for r in coolify_deployments.list_application_inventory()]
    return rows + [dict(r, kind="service") for r in coolify_ops.list_services()]


def lookup_uuid(ref, rows=None):
    """Exact Coolify name (case-insensitive, e.g. 'example-app:staging') or UUID -> UUID.
    Never a prefix or fuzzy match: an ambiguous or unknown name is refused with the candidates."""
    if not isinstance(ref, str) or not ref.strip() or len(ref) > 200:
        raise ValueError("Use the Coolify application or service UUID or its exact name")
    ref = ref.strip()
    rows = _inventory() if rows is None else rows
    if UUID.fullmatch(ref) and any(r.get("uuid") == ref for r in rows):
        return ref
    match = [r for r in rows if isinstance(r.get("name"), str) and r["name"].casefold() == ref.casefold()]
    if len(match) == 1 and isinstance(match[0].get("uuid"), str) and UUID.fullmatch(match[0]["uuid"]):
        return match[0]["uuid"]
    if len(match) > 1:
        raise ValueError("Name '" + ref + "' is ambiguous; use one of these UUIDs: " +
                         ", ".join(str(r.get("uuid")) + " (" + r["kind"] + ")" for r in match[:10]))
    raise ValueError(unknown_name_message(ref, rows))


def unknown_name_message(ref, rows):
    """Refusal text that leads with the names that look like `ref` (shared prefix,
    substring or close spelling), then the rest. Suggestions only, never a match."""
    import difflib
    names = sorted({str(r.get("name"))[:80] for r in rows if isinstance(r.get("name"), str) and r.get("name")})
    want = ref.casefold()
    def base(name):
        return name.casefold().split(":", 1)[0]
    near = [n for n in names if want in n.casefold() or base(n) == want.split(":", 1)[0] or n.casefold().startswith(want)]
    for n in difflib.get_close_matches(want, [n.casefold() for n in names], n=5, cutoff=0.6):
        hit = next(x for x in names if x.casefold() == n)
        if hit not in near:
            near.append(hit)
    # Suggestions first; no long list of unrelated names.
    if near:
        return ("Did you mean: " + ", ".join(near[:5]) + "? '" + ref + "' is not a known Coolify application or service;"
                " names must match exactly (include the :environment suffix).")
    msg = "Unknown Coolify application or service '" + ref + "'."
    if names:
        msg += (" Known names (first " + str(min(10, len(names))) + " of " + str(len(names)) + "): " + ", ".join(names[:10])
                + ". Use coolify_list_applications or coolify_list_services for the full list.")
    return msg


def queue(app_uuid, mode, label=None, source=None, extra=None):
    if not (isinstance(app_uuid, str) and UUID.fullmatch(app_uuid)):
        app_uuid = lookup_uuid(app_uuid)
    host, name, kind = resolve(app_uuid)
    rid = secrets.token_urlsafe(24)
    body = {"mode": mode, "app": app_uuid, "app_name": name, "app_kind": kind, "root": backup_root(host), "id": rid,
            "label": label, "source": source, **(extra or {})}
    import latency_ops
    with core.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        tables(db)
        db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)", (rid, host, json.dumps(body), KIND, int(time.time()) + 3600, "queued", ""))
        db.execute("INSERT INTO app_routines VALUES (?,?,?,?,?,?,?,NULL)", (rid, app_uuid, host, mode, label, int(time.time()), source))
        latency_ops.enqueue(db, rid)
    return {"id": rid, "state": "queued", "mode": mode, "application": name, "host": host, "approval": "none_required",
            "authority": "risk_profile:" + ("additive_backup" if mode == "backup" else "read_only"),
            "next_step": "Call job_wait with this id; no card is needed and none will appear."}


def request_backup(app_uuid):
    return queue(app_uuid, "backup")


def record(rid):
    if not isinstance(rid, str) or not ID.fullmatch(rid):
        raise ValueError("Invalid routine id")
    with core.transaction() as db:
        tables(db)
        row = db.execute("SELECT id,app,host,mode,label,created,source,result FROM app_routines WHERE id=?", (rid,)).fetchone()
    if not row:
        raise ValueError("Unknown routine id")
    out = dict(zip(("id", "app", "host", "mode", "label", "created", "source", "result"), row))
    out["result"] = json.loads(out["result"]) if out["result"] else None
    return out


def request_verify(backup_id, restore_test=True):
    b = record(backup_id)
    if b["mode"] != "backup" or not b["result"] or not b["result"].get("ok"):
        raise ValueError("Not a successful backup")
    return queue(b["app"], "verify", source=backup_id,
                 extra={"directory": b["result"]["directory"], "items": b["result"]["items"], "restore_test": bool(restore_test)})


def request_baseline(app_uuid, label=None):
    if label is not None and (not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9 _.:-]{1,60}", label)):
        raise ValueError("Label: 1-60 letters, digits, space, _ . : -")
    return queue(app_uuid, "baseline", label=label)


def request_compare(baseline_id, label="after"):
    b = record(baseline_id)
    if b["mode"] not in ("baseline", "backup") or not b["result"] or not b["result"].get("measurement"):
        raise ValueError("Not a completed baseline or backup with a measurement")
    out = queue(b["app"], "baseline", label=label, source=baseline_id)
    out.update(mode="compare", compared_with=baseline_id)
    return out


def compare(before, after):
    """Data retention: nothing that existed may shrink or disappear."""
    findings = []
    def index(m):
        out = {}
        for c in m:
            key = re.sub(r"-\d{8}T?\d{6}\w*$|-\d{12,}$", "", c["container"])
            for mm in c.get("mounts", []):
                out[(key, "mount", mm["name"])] = mm
            for db, tables_ in (c.get("tables") or {}).items():
                out[(key, "db", db)] = tables_
        return out
    b, a = index(before), index(after)
    compared = []
    for k, old in b.items():
        if k[1] == "mount":
            sq = old.get("sqlite", {})
            compared.append({"where": list(k), "files": old.get("files"), "sqlite_databases": len(sq),
                             "sqlite_tables": sum(len([t for t in c if not t.startswith("_")]) for c in sq.values())})
        else:
            compared.append({"where": list(k), "tables": len(old)})
        new = a.get(k)
        if new is None:
            findings.append({"where": list(k), "finding": "missing_after"})
            continue
        if k[1] == "mount":
            if new["files"] < old["files"]:
                findings.append({"where": list(k), "finding": "fewer_files", "before": old["files"], "after": new["files"]})
            for path, counts in old.get("sqlite", {}).items():
                now = new.get("sqlite", {}).get(path)
                if now is None:
                    findings.append({"where": list(k) + [path], "finding": "sqlite_missing_after"})
                    continue
                for t, n in counts.items():
                    if t.startswith("_"):
                        continue
                    if t not in now:
                        findings.append({"where": list(k) + [path, t], "finding": "table_missing_after"})
                    elif isinstance(now[t], int) and now[t] < n:
                        findings.append({"where": list(k) + [path, t], "finding": "fewer_rows", "before": n, "after": now[t]})
        else:
            for t, n in old.items():
                if t not in new:
                    findings.append({"where": list(k) + [t], "finding": "table_missing_after"})
                elif new[t] < n:
                    findings.append({"where": list(k) + [t], "finding": "fewer_rows", "before": n, "after": new[t]})
    return {"verdict": "retained" if not findings else "data_loss_suspected", "findings": findings[:100],
            "finding_count": len(findings), "compared_keys": len(b), "compared": compared[:50]}


def summarize(mode, proof, source):
    if mode == "backup":
        return {"outcome": "backup_verified_written", "directory": proof["directory"],
                "files": [{k: it[k] for k in ("file", "kind", "bytes", "sha256", "consistency")} for it in proof["items"]]}
    if mode == "verify":
        bad = [r for r in proof["results"] if not r.get("present") or r.get("sha256_match") is False or r.get("bytes_match") is False
               or r.get("gzip_ok") is False or r.get("restore_files_match") is False or r.get("integrity") not in (None, "ok")]
        return {"outcome": "backup_verified" if not bad else "backup_verification_failed", "checked": len(proof["results"]),
                "problems": bad[:20], "restore_scratch_removed": proof.get("restore_scratch_removed")}
    result = {"outcome": "baseline_recorded"}
    if source:
        old = record(source)["result"]
        result.update(retention=compare(old["measurement"], proof["measurement"]), compared_with=source)
        result["outcome"] = "retention_" + result["retention"]["verdict"]
    return result


def execute(action_id, host, raw):
    body = json.loads(raw)
    details = {"mode": "compare" if body["mode"] == "baseline" and body.get("source") else body["mode"], "application": body["app_name"], "app": body["app"], "host": host}
    core.job_update(action_id, "running", details)
    if resolve(body["app"])[0] != host or backup_root(host) != body["root"]:
        return {"exit_code": 125, "output": "Application or backup root changed before execution; nothing ran.", "outcome": "blocked_scope_changed"}
    payload = {k: body[k] for k in ("mode", "app", "root", "id")}
    if body["mode"] == "verify":
        payload.update(directory=body["directory"], items=body["items"], restore_test=body["restore_test"])
    result = core.run(host, ["python3", "-c", PROGRAM, json.dumps(payload)], elevate=True, timeout=TIMEOUT)
    try:
        proof = json.loads(result["output"].strip().splitlines()[-1])
    except (ValueError, IndexError, KeyError, AttributeError):
        return {"exit_code": result.get("exit_code") or 1, "output": "Routine output not readable.", "outcome": "routine_unconfirmed"}
    with core.transaction() as db:
        tables(db)
        db.execute("UPDATE app_routines SET result=? WHERE id=?", (json.dumps(proof), action_id))
    if not proof.get("ok") or result.get("exit_code") != 0:
        return {"exit_code": result.get("exit_code") or 1, "output": "Routine failed in phase " + str(proof.get("phase")) + ": "
                + str(proof.get("error")) + (" (" + proof["detail"] + ")" if proof.get("detail") else ""), "outcome": "routine_failed",
                "verification": {**details, "phase": proof.get("phase")}}
    summary = summarize(body["mode"], proof, body.get("source"))
    ok = summary["outcome"] in ("backup_verified_written", "backup_verified", "baseline_recorded", "retention_retained")
    return {"exit_code": 0 if ok else 1, "output": json.dumps(summary)[:6000], "outcome": summary["outcome"],
            "verification": {**details, **summary}}
