"""Origin-, namespace-, and action-scoped signer configuration."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .protocol import Challenge, ProtocolError, canonical_origin

CONFIG_SCHEMA = "ident.ssh-signer-config.v1"


@dataclass(frozen=True)
class Identity:
    id: str
    label: str
    key: Path
    origins: tuple[str, ...]
    namespaces: tuple[str, ...]
    actions: tuple[str, ...]
    source: str = "configured"
    fingerprint: str | None = None

    def permits(self, challenge: Challenge) -> bool:
        return (
            challenge.origin in self.origins
            and challenge.namespace in self.namespaces
            and challenge.action in self.actions
        )


def default_config_path() -> Path:
    if os.name == "nt":
        root = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    elif sys_platform() == "darwin":
        root = Path.home() / "Library" / "Application Support"
    else:
        root = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return root / "ident" / "ssh-signer.json"


def sys_platform() -> str:
    import sys
    return sys.platform


def load_config(
    path: Path | None = None, *, missing_ok: bool = False
) -> list[Identity]:
    path = path or default_config_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        if missing_ok:
            return []
        raise ProtocolError(f"signer configuration does not exist: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ProtocolError(f"signer configuration is invalid JSON: {path}") from exc
    if not isinstance(raw, dict) or raw.get("schema_version") != CONFIG_SCHEMA:
        raise ProtocolError("unsupported signer configuration schema")
    values = raw.get("identities")
    if not isinstance(values, list):
        raise ProtocolError("signer configuration must contain an identities list")
    result: list[Identity] = []
    seen: set[str] = set()
    for item in values:
        if not isinstance(item, dict):
            raise ProtocolError("every configured identity must be an object")
        identity_id = str(item.get("id", "")).strip()
        label = " ".join(str(item.get("label", "")).split())
        key_value = str(item.get("key", "")).strip()
        key = Path(os.path.expanduser(key_value)).resolve()
        origins = tuple(canonical_origin(str(v)) for v in item.get("origins", []))
        namespaces = tuple(str(v) for v in item.get("namespaces", []))
        actions = tuple(str(v) for v in item.get("actions", ["authenticate"]))
        if not identity_id or identity_id in seen or not label or not key_value:
            raise ProtocolError("identities need unique IDs, labels, and keys")
        if not origins or not namespaces or not actions:
            raise ProtocolError(f"identity {identity_id} needs origins, namespaces, and actions")
        seen.add(identity_id)
        result.append(Identity(identity_id, label, key, origins, namespaces, actions))
    return result


def save_identity(
    *,
    path: Path | None,
    identity_id: str,
    label: str,
    key: Path,
    origin: str,
    namespace: str,
    action: str = "authenticate",
) -> Path:
    path = path or default_config_path()
    identity_id = identity_id.strip()
    label = " ".join(label.split())
    if not identity_id or not label or not namespace.strip() or not action.strip():
        raise ProtocolError("identity ID, label, namespace, and action are required")
    data: dict[str, Any] = {"schema_version": CONFIG_SCHEMA, "identities": []}
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("schema_version") != CONFIG_SCHEMA:
            raise ProtocolError("refusing to overwrite an unsupported config")
    identities = [i for i in data.get("identities", []) if i.get("id") != identity_id]
    identities.append(
        {
            "id": identity_id,
            "label": label,
            "key": str(key.expanduser().resolve()),
            "origins": [canonical_origin(origin)],
            "namespaces": [namespace.strip()],
            "actions": [action.strip()],
        }
    )
    data["identities"] = identities
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(temp, 0o600)
    except OSError:
        pass
    os.replace(temp, path)
    return path
