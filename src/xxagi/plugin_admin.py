"""`xx plugins inspect|trust|disable|revoke|reset`: explicit, audited trust decisions.

`inspect` and `trust` read the plugin's manifest and hash its files. They
never import or run plugin code. `trust` pins the plugin's current identity
(entry point, distribution, fingerprint) and records exactly the
capabilities the user grants. The grants must match the manifest's
declaration: nothing is granted implicitly.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Sequence

from . import plugin_config as pc
from .agent import NAME_RE, ConfigError
from .capabilities import CAPABILITIES, ENFORCEMENT, NETWORK, WRITE_OUTPUT
from .integrity import IntegrityError, distribution_of, inspect_files
from .registry import GROUP, Registry, _entry_points
from .sandbox import landlock_abi, seccomp_supported
from .sanitize import safe_text


def _find(reg: Registry, name: str) -> Any:
    if not NAME_RE.match(name):
        raise ConfigError(f"invalid plugin name {safe_text(name)!r}")
    if name in reg.builtin:
        raise ConfigError(f"{name!r} is a built-in agent, not a plugin")
    try:
        eps = [ep for ep in (reg.entry_points or _entry_points)(GROUP) if ep.name == name]
    except Exception as exc:
        raise ConfigError(f"plugin metadata could not be read: {type(exc).__name__}") from None
    if not eps:
        raise ConfigError(f"no installed plugin is named {name!r} (see `xx plugins`)")
    if len(eps) > 1:
        raise ConfigError(f"{len(eps)} installed entry points use the name {name!r}; "
                          f"uninstall all but one before approving it")
    return eps[0]


def inspect(reg: Registry, name: str) -> List[str]:
    ep = _find(reg, name)
    st = reg.status_of(name)
    lines = [f"plugin:        {name}",
             f"status:        {st.status if st else 'unknown'}: {st.detail if st else ''}",
             f"entry point:   {safe_text(str(ep.value))}",
             f"distribution:  {safe_text(str(distribution_of(ep, GROUP)))}"]
    try:
        files = inspect_files(name, ep.value, reg.import_path)
    except IntegrityError as exc:
        lines.append(f"verification:  FAILED: {safe_text(str(exc))}")
        return lines
    lines += [f"location:      {safe_text(files.root)}",
              f"manifest:      {safe_text(files.manifest_path)} (plugin_api {files.manifest.plugin_api})",
              f"fingerprint:   {files.fingerprint} ({files.file_count} file(s))",
              "declared capabilities:" + ("" if files.manifest.capabilities else " none")]
    for cap in files.manifest.capabilities:
        lines.append(f"  {cap:<13} {CAPABILITIES[cap]}")
        lines.append(f"  {'':<13} enforcement: {ENFORCEMENT[cap]}")
    rec = pc.load_trust(reg.config_dir).records.get(name)
    if rec is not None:
        lines.append(f"trust record:  {rec.decision} since {rec.approved_at}"
                     + (f"; grants {', '.join(rec.grants) or 'none'}; timeout {rec.timeout_seconds}s; "
                        f"memory {rec.memory_mb} MB; enforcement {rec.enforcement}"
                        if rec.decision == "trusted" else ""))
    abi, filt = landlock_abi(), seccomp_supported()
    complete = abi >= 4 and filt
    lines.append(f"isolation:     worker process + resource limits; Landlock ABI {abi}; seccomp "
                 + ("available" if filt else "unavailable") + " "
                 + ("(kernel-enforced filesystem, TCP-port, socket-type and process rules; "
                    "capabilities dropped)" if complete else
                    "(INSUFFICIENT: plugins need enforcement 'best_effort' to run here)"))
    lines.append("note:          inspection reads files only; no plugin code was run")
    return lines


def _update(reg: Registry, action: str, name: str, record: Optional[pc.TrustRecord],
            detail: Dict[str, Any]) -> List[str]:
    cfg = pc.load_trust(reg.config_dir)
    if cfg.error:
        raise ConfigError(f"{cfg.error}; fix or remove {cfg.path} first")
    if record is None:
        if name not in cfg.records:
            raise ConfigError(f"no trust record for {name!r}")
        del cfg.records[name]
    else:
        cfg.records[name] = record
    try:
        pc.save_trust(cfg)
    except (OSError, pc.ConfigFileError) as exc:
        raise ConfigError(f"trust file not written: {exc}") from None
    out = [f"{action}: {name}"]
    err = pc.audit(reg.config_dir, action, name, detail)
    if err:
        out.append(f"warning: {err}")
    reset(reg, name, quiet=True)
    return out


def trust(reg: Registry, name: str, grants: Sequence[str], timeout: int, memory_mb: int,
          output_dir: Optional[str], ports: Sequence[int], best_effort: bool) -> List[str]:
    ep = _find(reg, name)
    try:
        files = inspect_files(name, ep.value, reg.import_path)
    except IntegrityError as exc:
        raise ConfigError(f"cannot approve {name!r}: {exc}") from None
    unknown = sorted(set(grants) - set(CAPABILITIES))
    if unknown:
        raise ConfigError(f"unknown capability {safe_text(unknown[0])!r} "
                          f"(known: {', '.join(sorted(CAPABILITIES))})")
    declared, granted = set(files.manifest.capabilities), set(grants)
    if declared - granted:
        raise ConfigError(f"{name!r} declares {', '.join(sorted(declared - granted))}; grant each "
                          f"explicitly with --grant, or don't approve the plugin")
    if granted - declared:
        raise ConfigError(f"{name!r} does not declare {', '.join(sorted(granted - declared))}; "
                          f"undeclared capabilities can't be granted")
    out_dir = None
    if WRITE_OUTPUT in granted:
        if not output_dir:
            raise ConfigError("write_output needs --output-dir DIR")
        out_dir = os.path.realpath(output_dir)
        if not os.path.isdir(out_dir):
            raise ConfigError("--output-dir must be an existing directory")
    elif output_dir:
        raise ConfigError("--output-dir needs --grant write_output")
    if NETWORK in granted and not ports:
        raise ConfigError("network needs at least one --port")
    if ports and NETWORK not in granted:
        raise ConfigError("--port needs --grant network")
    record = pc.TrustRecord(
        name, "trusted", pc.now_utc(), f"{files.module}:{files.attr}", distribution_of(ep, GROUP),
        files.fingerprint, tuple(sorted(granted)), timeout, memory_mb, out_dir,
        tuple(sorted(set(ports))), "best_effort" if best_effort else "required")
    try:
        pc.parse_record(name, record.to_json())  # same validation as when it's read back
    except ValueError as exc:
        raise ConfigError(str(exc)) from None
    out = _update(reg, "trust", name, record, {"fingerprint": files.fingerprint,
                                                "grants": sorted(granted),
                                                "entry_point": record.entry_point,
                                                "distribution": record.distribution,
                                                "enforcement": record.enforcement})
    out.append(f"  pinned {files.fingerprint}; grants: {', '.join(sorted(granted)) or 'none'}")
    out.append("  the plugin runs as you, in a restricted worker process; see docs/SECURITY_MODEL.md")
    return out


def disable(reg: Registry, name: str) -> List[str]:
    if not NAME_RE.match(name) or name in reg.builtin:
        raise ConfigError(f"invalid plugin name {safe_text(name)!r}")
    return _update(reg, "disable", name, pc.TrustRecord(name, "disabled", pc.now_utc()), {})


def revoke(reg: Registry, name: str) -> List[str]:
    return _update(reg, "revoke", name, None, {})


def reset(reg: Registry, name: Optional[str], quiet: bool = False) -> List[str]:
    """Clear failure counts and quarantine (all plugins if name is None)."""
    state = pc.load_state(reg.config_dir)
    if state.error or name is None:
        state = pc.StateStore(state.path)  # rewrite an invalid file from scratch
    elif name in state.plugins:
        del state.plugins[name]
    elif quiet:
        return []
    try:
        pc.save_state(state)
    except (OSError, pc.ConfigFileError) as exc:
        raise ConfigError(f"plugin state not written: {exc}") from None
    if quiet:
        return []
    err = pc.audit(reg.config_dir, "reset", name or "*", {})
    return [f"reset: {name or 'all plugins'}"] + ([f"warning: {err}"] if err else [])
