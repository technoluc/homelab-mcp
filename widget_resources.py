"""Content-addressed, immutable widget resources, independent of runtime release."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType

MARKER = "__HOMELAB_WIDGET_BUILD__"


@dataclass(frozen=True)
class Widget:
    kind: str
    digest: str
    uri: str
    html: str

    @property
    def build(self):
        return self.digest[:16]


def render_widget(kind, template):
    if kind not in ("approval", "dashboard", "mobile-probe"):
        raise ValueError("Unknown widget kind")
    if template.count(MARKER) != 1:
        raise ValueError("Widget must have exactly one build marker")
    if kind in ("approval", "dashboard"):
        flag = "const DASHBOARD_ONLY=false;"
        if template.count(flag) != 1:
            raise ValueError("Missing or ambiguous dashboard flag")
        if kind == "dashboard":
            template = template.replace(flag, "const DASHBOARD_ONLY=true;")
    # Hash the canonical rendered template before substituting its own build
    # marker (a self-referential hash would otherwise be impossible).
    digest = sha256(template.encode("utf-8")).hexdigest()
    uri = f"ui://homelab/{kind}-{digest}.html"
    return Widget(kind, digest, uri, template.replace(MARKER, digest[:16]))


def load_widgets(root=None):
    root = Path(root) if root is not None else Path(__file__).resolve().parent
    approval = (root / "approval.html").read_text(encoding="utf-8")
    probe = (root / "mobile_probe.html").read_text(encoding="utf-8")
    # Freeze the exact content used to derive the advertised URI at startup.
    return MappingProxyType({
        kind: render_widget(kind, template)
        for kind, template in (
            ("approval", approval), ("dashboard", approval), ("mobile-probe", probe)
        )
    })


def native_widget_enabled(kinds, env_name, root=None, environ=None):
    """Use packaged SDK artifacts by default, preserving explicit legacy overrides.

    Source checkouts and legacy images without these files keep the old resources.
    A partially packaged set must not silently fall back; its loader will reject it.
    """
    import os
    root = Path(root) if root is not None else Path(__file__).resolve().parent
    environ = os.environ if environ is None else environ
    if env_name in environ:
        return environ[env_name].lower() == "true"
    return any((root / f"native_{kind}.{suffix}").exists()
               for kind in kinds for suffix in ("html", "sha256"))


def load_native_widgets(root=None):
    """Load exact packaged SDK artifacts; release approval is separate from integrity."""
    import re
    root = Path(root) if root is not None else Path(__file__).resolve().parent
    widgets = dict(load_widgets(root))
    for kind in ("approval", "dashboard"):
        raw = (root / f"native_{kind}.html").read_bytes()
        digest = (root / f"native_{kind}.sha256").read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[a-f0-9]{64}", digest) or sha256(raw).hexdigest() != digest:
            raise RuntimeError(f"Native {kind} artifact integrity mismatch")
        template = raw.decode("utf-8")
        if template.count(MARKER) != 1:
            raise RuntimeError(f"Invalid native {kind} build marker")
        widgets[kind] = Widget(kind, digest, f"ui://homelab/{kind}-{digest}.html", template.replace(MARKER, digest[:16]))
    return MappingProxyType(widgets)
