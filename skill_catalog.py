"""Publish the fixed, reviewed skill package. No runtime filesystem discovery."""
from pathlib import Path
import json
from fastmcp import Skill
from fastmcp.skills.provider import SkillCatalogProvider

ROOT = Path(__file__).resolve().parent
SKILL_ROOT = ROOT / "skills" / "homelab-mcp"
SKILL_FILES = ("SKILL.md", "agents/openai.yaml", "references/approvals.md", "references/deployments.md", "references/diagnostics.md", "references/infrastructure.md", "references/tool-selection.md", "references/troubleshooting.md",)
SKILL_URI = "skill://homelab-mcp/SKILL.md"

def load_skill():
    # Fixed allowlist, immutable build inputs; no config, secrets, logs or host paths.
    files = {}
    for name in SKILL_FILES:
        path = SKILL_ROOT / name
        if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(SKILL_ROOT.resolve()):
            raise RuntimeError("Missing or unsafe packaged skill file")
        files[name] = path.read_bytes()
    return Skill.from_files(files)

def load_version():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))["version"]

SKILL = load_skill()
SKILL_VERSION = load_version()
PROVIDER = SkillCatalogProvider([SKILL])
