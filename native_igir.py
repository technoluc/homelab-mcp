"""Read-only Igir widget projection, using the existing NAS scope and adapters."""
import json
import re
import time
import export_store
import nas_ops

PAGE_SIZE = 25
BLOCKS = 4
MAX_BLOCK = 10000000
COUNTS = ("distinct_file_paths", "archive_member_occurrences",
          "distinct_path_member_pairs", "candidate_game_packages",
          "unique_games", "unique_content", "plan_units")
GROUPS = ("findings_by_category", "file_paths_by_primary_category",
          "archive_members_by_primary_category", "plan_actions", "bios_states")


def count(value):
    return value if type(value) is int and 0 <= value <= 2**53-1 else None


def inspect_summary(path, output, size, block, tail, next_block):
    """Recognize the observed inspect-summary schema, never infer unique content."""
    if (not path.endswith("-inspect-summary.json") or block != 0 or tail
            or next_block is not None or size is None or size > BLOCKS*4096
            or len(output.encode("utf-8")) != size):
        return None
    try:
        raw = json.loads(output)
        if not isinstance(raw, dict) or any(k not in raw for k in COUNTS):
            return None
        values = {k: count(raw[k]) for k in COUNTS}
        if any(values[k] is None and (k not in ("unique_games", "unique_content")
                                     or raw[k] is not None) for k in COUNTS):
            return None
        groups = {}
        for key in GROUPS:
            group = raw.get(key)
            if (not isinstance(group, dict) or len(group)>100
                    or any(not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", k)
                           or count(v) is None for k,v in group.items())):
                return None
            groups[key] = group
        return {"counts": values, "groups": groups,
                "coverage": "historical_inspect_report_not_current_inventory"}
    except (ValueError, TypeError):
        return None


DEDUPE_SUFFIX = "-staging-refresh-dedupe-summary.json"
RUN_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9]{1,12}")
DEDUPE_COUNTS = ("external_metadata_checked", "inode_only_differences", "reconciled_moved",
                 "reconciled_deleted", "skipped_prior", "processed", "staging_processed",
                 "rom_mutations", "remote_writes")
DEDUPE_FLAGS = ("db_committed", "apply_allowed", "full_rehash", "hashes_reused",
                "physical_hash_verification_required")
DEDUPE_GROUPS = ("areas", "logical_bytes", "counts", "candidate_bytes", "prior_skipped_counts")


def dedupe_summary(path, output, size, block, tail, next_block):
    """Project the observed central-index schema without deriving deletion authority."""
    if (not path.endswith(DEDUPE_SUFFIX) or block != 0 or tail or next_block is not None
            or size is None or size>BLOCKS*4096 or len(output.encode("utf-8"))!=size):
        return None
    try:
        run=path.rsplit("/",1)[-1][:-len(DEDUPE_SUFFIX)]
        raw=json.loads(output)
        if (not RUN_ID.fullmatch(run) or raw.get("run")!=run or raw.get("external_run")!=run
                or raw.get("policy")!="staging-refresh-dedupe-v1"
                or not isinstance(raw.get("state"),str) or not re.fullmatch(r"[A-Z_]{1,80}",raw["state"])):
            return None
        values={k:count(raw.get(k)) for k in DEDUPE_COUNTS}
        if any(v is None for v in values.values()) or any(type(raw.get(k)) is not bool for k in DEDUPE_FLAGS):
            return None
        groups={}
        for key in DEDUPE_GROUPS:
            group=raw.get(key)
            if (not isinstance(group,dict) or len(group)>100
                    or any(not re.fullmatch(r"[A-Za-z0-9_-]{1,80}",k) or count(v) is None for k,v in group.items())):
                return None
            groups[key]=group
        return {"counts":values,"groups":groups,
                "metadata":{"run":run,"state":raw["state"],"policy":raw["policy"],
                            **{k:raw[k] for k in DEDUPE_FLAGS}},
                "coverage":"historical_central_index_review_not_physical_verification"}
    except (ValueError,TypeError,AttributeError):
        return None


def latest_run(source, validate_directory):
    """Read the latest directory candidate from the fixed NAS status adapter."""
    base={"schema":1,"kind":"igir_latest","status":"unavailable","run":None,"pid_observation":None}
    try:
        raw=source()
        if raw.get("host")!=nas_ops.HOST or raw.get("collection_status")!="ok" or raw.get("truncated") is not False:
            return base
        output=raw.get("output")
        if not isinstance(output,str) or len(output)>65536:
            return base
        # The status script emits this header before any untrusted log text.
        lines=output.splitlines()
        if not lines or lines[0]!="=== Igir storage (KiB) ===":
            return base
        lines=lines[:next((i for i,l in enumerate(lines) if l.startswith("=== Latest console tail") or l=="Console unavailable"),len(lines))]
        markers=[(i,l) for i,l in enumerate(lines) if l.startswith("Latest directory candidate: ")]
        if not markers and lines[-1:]==["No run directory observed"]:
            return {**base,"status":"ok","observed_at":int(time.time()),"coverage":"latest_directory_candidate"}
        if len(markers)!=1:
            return base
        i,line=markers[0]
        path=line.split(": ",1)[1]
        if not re.fullmatch(r"runs/"+RUN_ID.pattern,path) or i+1>=len(lines):
            return base
        validate_directory(path)
        states={"Candidate PID exists (identity not verified)":"exists_identity_unverified",
                "Candidate PID absent or inaccessible":"absent_or_inaccessible",
                "PID unverified":"unverified"}
        pid=states.get(lines[i+1])
        if pid is None:
            return base
        return {**base,"status":"ok","run":path,"pid_observation":pid,
                "observed_at":int(time.time()),"coverage":"latest_directory_candidate_not_process_identity"}
    except Exception:
        return base


def browse(source, validate_directory, validate_file, directory="reports", offset=0):
    """One existing bounded directory listing, with exact parent/child identities."""
    directory = validate_directory(directory)
    if type(offset) is not int or not 0 <= offset <= 10000 or offset % PAGE_SIZE:
        raise ValueError("Invalid Igir page")
    base = {"schema":1,"section":"igir_reports","directory":directory,"offset":offset,
            "status":"unavailable","rows":[],"has_more":False}
    try:
        raw = source(directory=directory,offset=offset,limit=PAGE_SIZE)
        if (raw.get("host")!=nas_ops.HOST or raw.get("directory")!=directory
                or raw.get("collection_status")!="ok" or type(raw.get("has_more")) is not bool):
            return base
        items = raw.get("items")
        if not isinstance(items,list) or len(items)>PAGE_SIZE:
            return base
        more = raw["has_more"]
        if raw.get("next_offset") != (offset+PAGE_SIZE if more else None) or (more and len(items)!=PAGE_SIZE):
            return base
        rows=[]
        seen=set()
        for row in items:
            kind,path=row["kind"],row["path"]
            if (not isinstance(path,str) or "/" not in path or path.rsplit("/",1)[0]!=directory
                    or path in seen):
                return base
            if kind=="directory":
                validate_directory(path)
            elif kind=="file":
                validate_file(path)
            else:
                return base
            seen.add(path)
            rows.append({"kind":kind,"path":path})
        return {**base,"status":"ok","rows":rows,"has_more":more,
                "observed_at":int(time.time()),"coverage":"scoped_live_listing_not_immutable"}
    except Exception:
        return base


def read_report(source, validate_file, root, path, block=0, tail=False):
    """Render the original bounded text read as data, not HTML or instructions."""
    path = validate_file(path)
    if type(block) is not int or not 0<=block<=MAX_BLOCK or type(tail) is not bool or (tail and block):
        raise ValueError("Invalid Igir byte page")
    base={"schema":1,"kind":"igir_report","path":path,"block":block,"tail":tail,
          "status":"unavailable","next_block":None}
    try:
        raw=source(path=path,block=block,blocks=BLOCKS,tail=tail)
        if (raw.get("host")!=nas_ops.HOST or raw.get("path")!=path or raw.get("block")!=block
                or raw.get("blocks")!=BLOCKS or raw.get("tail") is not tail
                or raw.get("collection_status")!="ok" or raw.get("truncated") is not False):
            return base
        output=raw.get("output")
        size=raw.get("size_bytes_observed")
        next_block=raw.get("next_block")
        if (not isinstance(output,str) or len(output)>65536
                or (size is not None and count(size) is None)
                or (next_block is not None and (type(next_block) is not int or next_block!=block+BLOCKS))
                or (tail and next_block is not None)):
            return base
        if next_block is not None and next_block>MAX_BLOCK:
            next_block=None
        summary=inspect_summary(path,output,size,block,tail,next_block)
        if summary is None:
            summary=dedupe_summary(path,output,size,block,tail,next_block)
        # Observed size is advisory; original approval/execution rechecks source and storage.
        ceiling=export_store.policy()["max_bytes"]
        return {**base,"status":"ok","observed_at":int(time.time()),"blocks":BLOCKS,
                "size_bytes_observed":size,"next_block":next_block,"text":output,
                "summary":summary,"export_path":root+"/"+path,
                "export_within_limit":None if size is None else not ceiling or size<=ceiling,
                "coverage":"bounded_live_text_not_immutable"}
    except Exception:
        return base
