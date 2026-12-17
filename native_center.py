"""Official SDK Control Center resource; fail closed on artifact integrity mismatch."""
from hashlib import sha256
from pathlib import Path
from typing import Literal
import re
import json
from native_widget_views import read_page, refresh_page
from native_specialists import read_specialist, read_host_health, read_service_detail, read_migration_evidence

Section = Literal["summary", "hosts", "containers", "services", "cup_updates", "warnings", "topology_nodes", "topology_edges", "topology_proxmox", "topology_arcane"]
MARKER = "__HOMELAB_WIDGET_BUILD__"


def load_artifact(root):
    root = Path(root)
    expected = (root / "native_center.sha256").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise RuntimeError("Missing native center digest")
    raw = (root / "native_center.html").read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise RuntimeError("Native center artifact changed")
    html = raw.decode("utf-8")
    if html.count(MARKER) != 1:
        raise RuntimeError("Invalid native center marker")
    return f"ui://homelab/control-center-{expected}.html", html.replace(MARKER, expected[:16])


def with_refresh_hint(result):
    """A stale snapshot is shown as-is (no implicit collection); say how to refresh it."""
    if isinstance(result, dict) and result.get("stale") is True:
        age = result.get("age_seconds")
        result = {**result, "refresh_hint": ("Snapshot is " + (str(age // 60) + " min" if type(age) is int and age >= 0 else "of unknown age")
                  + " old, beyond its TTL. Once past its TTL, a read-only background refresh starts automatically (cached CUP read, no new CUP scan); reopen in a minute, use the widget's refresh button, or call infra_refresh with refresh_cup=false (read-only, no CUP scan).")}
    return result


def register(mcp, page, root=None, specialists=None, health_source=None, health_hosts=(), service_lookup=None, deployments=None, configuration=None, dependencies=None, impact=None, refresh=None, batch_discovery=None, service_runtime=None, service_endpoint=None, job_source=None, postflight=None, igir_browse=None, igir_read=None, igir_latest=None, cancel_offer=None, cancel_confirm=None, job_inbox=None, action_cancel_offer=None, action_cancel_confirm=None, active_stop_offer=None, active_stop_confirm=None, output_source=None):
    artifact_root = Path(root or Path(__file__).resolve().parent)
    uri, html = load_artifact(artifact_root)
    # A companion resource is available on demand, not injected into every UI
    # payload. Keep legacy/test artifact sets without sidecars compatible.
    notice_path = artifact_root / "THIRD_PARTY_NOTICES.txt"
    notice_hash = artifact_root / "THIRD_PARTY_NOTICES.sha256"
    if notice_path.exists() or notice_hash.exists():
        notice_bytes = notice_path.read_bytes()
        digest = notice_hash.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[a-f0-9]{64}", digest) or sha256(notice_bytes).hexdigest() != digest:
            raise RuntimeError("Third-party notices integrity mismatch")
        notice_text = notice_bytes.decode("utf-8")
        @mcp.resource(f"homelab://third-party-notices/{digest}", mime_type="text/plain")
        def third_party_notices() -> str:
            return notice_text
    auth = {"securitySchemes": [{"type": "oauth2", "scopes": ["openid", "offline_access"]}]}
    ro = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}

    @mcp.resource(uri, mime_type="text/html;profile=mcp-app",
                  meta={"ui": {"prefersBorder": True, "csp": {"connectDomains": [], "resourceDomains": []}}})
    def native_center_resource() -> str:
        return html

    @mcp.tool(annotations=ro, meta={**auth, "ui": {"resourceUri": uri}, "openai/outputTemplate": uri})
    def homelab_control_center() -> dict:
        """Show the stored infrastructure snapshot inline. Does not refresh infrastructure or CUP, execute, or authorize changes. When stale, the result names the read-only refresh to use."""
        return with_refresh_hint(read_page(page, "summary"))

    @mcp.tool(annotations=ro, meta={**auth, "ui": {"resourceUri": uri}, "openai/outputTemplate": uri})
    def homelab_service_manager() -> dict:
        """Open the service and update inventory inline. Starts with stored observations; explicit widget discovery uses existing CUP and batch adapters. Never authorizes or executes updates."""
        return read_page(page, "services")

    @mcp.tool(annotations=ro, meta={**auth, "ui": {"visibility": ["app"]},
                                    "openai/visibility": "private", "openai/widgetAccessible": True})
    def homelab_center_page(section: Section, offset: int = 0, snapshot_id: str | None = None, query: str = "", sort: Literal["source", "name"] = "source") -> dict:
        """Read one bounded snapshot page; search and sort across the stored section."""
        return read_page(page, section, offset, snapshot_id, query, sort)

    @mcp.tool(annotations={**ro, "idempotentHint": False}, meta={**auth, "ui": {"visibility": ["app"]},
                                    "openai/visibility": "private", "openai/widgetAccessible": True})
    def homelab_center_refresh(section: Section = "summary") -> dict:
        """Explicitly collect infrastructure via the existing read-only refresh. Never invokes CUP."""
        return refresh_page(refresh, page, section)

    @mcp.tool(annotations=ro, meta={**auth, "ui": {"visibility": ["app"]},
                                    "openai/visibility": "private", "openai/widgetAccessible": True})
    def homelab_specialist_page(section: Literal["jobs", "performance", "igir_reports", "igir_storage"], offset: int = 0, job_filter: Literal["all","pending","active","history"] = "all") -> dict:
        """Read a live ledger page or existing specialist observation. No execution or refresh."""
        if section=="jobs" and job_inbox is not None:
            return job_inbox(job_filter,offset)
        if job_filter!="all":
            raise ValueError("Job filter unavailable for this source")
        # The first Igir page and subsequent navigation must use the same
        # existing scoped observation, when the browse adapter is available.
        if section=="igir_reports" and igir_browse is not None:
            return igir_browse("reports", offset)
        return read_specialist(specialists or {}, section, offset)

    @mcp.tool(annotations=ro, meta={**auth, "ui":{"visibility":["app"]},
                                    "openai/visibility":"private","openai/widgetAccessible":True})
    def homelab_host_health(host: str) -> dict:
        """Explicit bounded CPU, RAM, root storage and incident metrics for one configured host. No refresh or mutation."""
        return read_host_health(health_source, health_hosts, host)

    @mcp.tool(annotations=ro, meta={**auth, "ui":{"visibility":["app"]},
                                    "openai/visibility":"private","openai/widgetAccessible":True})
    def homelab_service_detail(node_id: str, snapshot_id: str, deployment_offset: int = 0) -> dict:
        """Read one live page of Coolify deployment records or redacted configuration evidence for one exact stored service."""
        return read_service_detail(service_lookup, deployments, configuration, node_id, snapshot_id, deployment_offset)

    @mcp.tool(annotations=ro, meta={**auth, "ui":{"visibility":["app"]},
                                    "openai/visibility":"private","openai/widgetAccessible":True})
    def homelab_migration_evidence(node_id: str, snapshot_id: str, dependency_offset: int = 0, impact_offset: int = 0) -> dict:
        """Stored direct dependencies and potential downstream impact for one exact node. No backup, restore or migration execution or safety declaration."""
        return read_migration_evidence(dependencies, impact, node_id, snapshot_id, dependency_offset, impact_offset)

    # Optional only for development fixtures; normal server always supplies
    # the existing production adapters. No additional operator configuration.
    private = {**auth, "ui": {"visibility": ["app"]},
               "openai/visibility": "private", "openai/widgetAccessible": True}
    if batch_discovery is not None:
        @mcp.tool(annotations={**ro, "idempotentHint": False}, meta=private)
        def homelab_batch_candidates() -> dict:
            """Explicitly collect fresh CUP batch candidates. No action preparation or execution."""
            return batch_discovery()

    if service_runtime is not None:
        @mcp.tool(annotations=ro, meta=private)
        def homelab_service_runtime(node_id: str, snapshot_id: str) -> dict:
            """Independently observe an exact Compose stack's current runtime containers and health."""
            return service_runtime(node_id, snapshot_id)

    if service_endpoint is not None:
        @mcp.tool(annotations=ro, meta=private)
        def homelab_service_endpoint(node_id: str, snapshot_id: str, component: str, domain: str, path: Literal["/", "/health", "/healthz", "/ready", "/readyz", "/status"] = "/") -> dict:
            """Explicit guarded HTTPS HEAD observation of one currently configured Compose route."""
            return service_endpoint(node_id, snapshot_id, component, domain, path)

    if job_source is not None:
        @mcp.tool(annotations=ro, meta=private)
        def homelab_job_evidence(action_id: str) -> dict:
            """Read structured evidence from one original owner job, without logs or payload."""
            return job_source(action_id)

    if output_source is not None:
        @mcp.tool(annotations=ro, meta=private)
        def homelab_job_output_page(action_id: str, run_id: str, offset: int = 0) -> dict:
            """Read one existing sanitized UTF-8 output page; never execute or replay."""
            return output_source(action_id, run_id, offset)

    if postflight is not None:
        @mcp.tool(annotations=ro, meta=private)
        def homelab_job_postflight(action_id: str, host: str, service_uuid: str) -> dict:
            """Reobserve only an exact Coolify stack recorded by the job."""
            return postflight(action_id, host, service_uuid)

    if igir_browse is not None:
        @mcp.tool(annotations=ro, meta=private)
        def homelab_igir_browse(directory: str = "reports", offset: int = 0) -> dict:
            """Explicitly list one scoped existing Igir run/report directory."""
            return igir_browse(directory, offset)

    if igir_read is not None:
        @mcp.tool(annotations=ro, meta=private)
        def homelab_igir_read(path: str, block: int = 0, tail: bool = False) -> dict:
            """Read one bounded text page of an existing scoped Igir report."""
            return igir_read(path, block, tail)

    if igir_latest is not None:
        @mcp.tool(annotations=ro, meta=private)
        def homelab_igir_latest() -> dict:
            """Read the latest Igir run-directory candidate, not process identity."""
            return igir_latest()

    if cancel_offer is not None and cancel_confirm is not None:
        from fastmcp.tools import ToolResult
        decision_meta = {"readOnlyHint": False, "destructiveHint": False,
                         "idempotentHint": False, "openWorldHint": False}

        @mcp.tool(annotations=decision_meta, meta=private)
        def homelab_transfer_cancel_offer(action_id: str) -> ToolResult:
            """Prepare widget-only withdrawal of one original queued transfer; no cancellation yet."""
            result, nonce = cancel_offer(action_id)
            return ToolResult(content=json.dumps(result), structured_content=result,
                              meta={"cancel_nonce": nonce} if nonce is not None else {})

        @mcp.tool(annotations={**decision_meta, "destructiveHint": True}, meta=private)
        def homelab_transfer_cancel_confirm(action_id: str, cancel_token: str) -> dict:
            """Consume a private human confirmation; withdraw only an unclaimed queued transfer."""
            return cancel_confirm(action_id, cancel_token)

    if action_cancel_offer is not None and action_cancel_confirm is not None:
        from fastmcp.tools import ToolResult
        decision_meta={"readOnlyHint":False,"destructiveHint":False,
                       "idempotentHint":False,"openWorldHint":False}
        @mcp.tool(annotations=decision_meta,meta=private)
        def homelab_action_cancel_offer(action_id: str) -> ToolResult:
            """Prepare widget-only rejection or withdrawal of the original unclaimed action."""
            result,nonce=action_cancel_offer(action_id)
            return ToolResult(content=json.dumps(result),structured_content=result,
                              meta={"cancel_nonce":nonce} if nonce is not None else {})

        @mcp.tool(annotations={**decision_meta,"destructiveHint":True},meta=private)
        def homelab_action_cancel_confirm(action_id: str,cancel_token: str) -> dict:
            """Consume a private human confirmation bound to exact pending/queued state. Never stops active work."""
            return action_cancel_confirm(action_id,cancel_token)

    if active_stop_offer is not None and active_stop_confirm is not None:
        from fastmcp.tools import ToolResult
        decision_meta={"readOnlyHint":False,"destructiveHint":False,"idempotentHint":False,"openWorldHint":True}
        @mcp.tool(annotations=decision_meta,meta=private)
        def homelab_active_transfer_stop_offer(action_id:str)->ToolResult:
            """Prepare widget-only stop review for the exact existing managed transfer session."""
            result,nonce=active_stop_offer(action_id)
            return ToolResult(content=json.dumps(result),structured_content=result,
                              meta={"cancel_nonce":nonce} if nonce is not None else {})

        @mcp.tool(annotations={**decision_meta,"destructiveHint":True},meta=private)
        def homelab_active_transfer_stop_confirm(action_id:str,cancel_token:str)->dict:
            """Human-confirmed cooperative session stop, outside worker queue. Request acknowledgement is not proof of closure."""
            return active_stop_confirm(action_id,cancel_token)

    return uri
