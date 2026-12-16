"""Synchronize Baserow plugin versions and prepend release notes."""

import argparse
import json
import re
import tomllib
from datetime import UTC, datetime
from pathlib import Path

PLUGIN = Path("plugins/baserow_oidc")
CHANGELOG = Path("CHANGELOG.md")
MARKER = "<!-- version list -->"


def prepare_release(root: Path, version: str, notes: str) -> None:
    """Validate the release inputs before updating the three manifests and log."""
    notes = notes.strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or not notes:
        raise ValueError("Expected a numeric X.Y.Z version and nonempty release notes")

    changelog = root / CHANGELOG
    history = changelog.read_text()
    if history.count(MARKER) != 1 or f"\n## v{version} (" in history:
        raise ValueError("Expected one version list marker and an unpublished version")

    plugin = root / PLUGIN
    backend = plugin / "backend/pyproject.toml"
    project = backend.read_text()
    current = tomllib.loads(project)["project"]["version"]
    updated, count = re.subn(
        rf'^version = "{re.escape(current)}"$',
        f'version = "{version}"',
        project,
        flags=re.MULTILINE,
    )
    if count != 1:
        raise ValueError("Expected a single project version in pyproject.toml")

    updates = {backend: updated}
    for path in (
        plugin / "baserow_plugin_info.json",
        plugin / "web-frontend/package.json",
    ):
        manifest: dict[str, object] = json.loads(path.read_text())
        if manifest["version"] != current:
            raise ValueError(f"Inconsistent plugin version in {path}")
        manifest["version"] = version
        updates[path] = json.dumps(manifest, indent=2) + "\n"

    date = datetime.now(UTC).date()
    entry = f"\n\n## v{version} ({date})\n\n{notes}"
    updates[changelog] = history.replace(MARKER, MARKER + entry, 1)
    for path, content in updates.items():
        path.write_text(content)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("notes_file", type=Path)
    args = parser.parse_args()
    prepare_release(Path.cwd(), args.version, args.notes_file.read_text())
