"""Auto-discover locally installed analysis assets so a default `mal-agent web` / `analyze`
run uses every tool that is actually present.

Several tools are opt-in via environment variables (EMBER_MODEL_PATH, the IOC blocklists). Left unset, the EMBER classifier -- the component that decides PE files --
silently does not run and most results fall through to a weak fallback ("undetermined"). This
fills in only variables that are UNSET and whose target file exists; it never overrides a
value the user set. The research harness does not call it, so published experiments are
unaffected. Opt out with MAL_AGENT_NO_LOCAL_DEFAULTS=1.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Optional

_REPO = Path(__file__).resolve().parent.parent

# env var -> (path relative to a tools root, ...)
_TOOLS_ASSETS = {
    "EMBER_MODEL_PATH": ("ember-models/EMBER2024_all.model", "ember-models/EMBER2024_PE.model"),
    "YARA_RULES_PATH": ("yara-forge-core/packages/core/yara-rules-core.yar", "yara-rules"),
    # KNOWN_GOOD_HASHES_PATH is deliberately NOT auto-discovered: an allowlist makes a hash
    # benign unconditionally, so a file planted in a shared location would whitelist malware.
    # It stays explicit opt-in (set the env var yourself).
}
# env var -> path relative to the repo
_REPO_ASSETS = {
    "DOMAIN_BLOCKLIST_PATH": ("dataset/blocklists/hagezi_tif_medium_domains.txt",),
    "IP_BLOCKLIST_PATH": ("dataset/blocklists/shadowwhisperer_ips_raw.txt",),
}


def _tool_roots() -> list[Path]:
    roots = []
    if os.getenv("MAL_AGENT_TOOLS_DIR"):
        roots.append(Path(os.environ["MAL_AGENT_TOOLS_DIR"]))
    roots += [Path("D:/Tools"), Path.home() / "Tools", _REPO / "tools"]
    return roots


def apply_local_defaults(environ: Optional[dict] = None, roots: Optional[list[Path]] = None,
                         repo: Optional[Path] = None) -> dict[str, str]:
    """Set unset env vars to existing local assets. Returns {var: path} for what it set."""
    env = os.environ if environ is None else environ
    if env.get("MAL_AGENT_NO_LOCAL_DEFAULTS"):
        return {}
    roots = _tool_roots() if roots is None else roots
    repo = _REPO if repo is None else repo
    applied: dict[str, str] = {}
    for var, rels in _TOOLS_ASSETS.items():
        if env.get(var):
            continue
        hit = next((r / rel for r in roots for rel in rels if (r / rel).is_file()), None)
        if hit:
            env[var] = str(hit)
            applied[var] = str(hit)
    for var, rels in _REPO_ASSETS.items():
        if env.get(var):
            continue
        hit = next((repo / rel for rel in rels if (repo / rel).is_file()), None)
        if hit:
            env[var] = str(hit)
            applied[var] = str(hit)
    # Detect It Easy's CLI: point DIEC_PATH at the one executable. PATH is never modified, so
    # nothing else in the tools folder can shadow a system command.
    if not env.get("DIEC_PATH") and not shutil.which("diec", path=env.get("PATH")):
        exe = "diec.exe" if os.name == "nt" else "diec"
        hit = next((r / "die" / exe for r in roots if (r / "die" / exe).is_file()), None)
        if hit:
            env["DIEC_PATH"] = str(hit)
            applied["DIEC_PATH"] = str(hit)
    return applied
