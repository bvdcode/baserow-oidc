"""Check release metadata and the archive consumed by the Baserow installer."""

import json
import subprocess
import tarfile
import tomllib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.prepare_release import CHANGELOG, MARKER, PLUGIN, prepare_release

NOTES = "Add OpenID Connect\n\n- Preserve invitations.\n- Verify the issuer."
MANIFEST = PLUGIN / "baserow_plugin_info.json"
FRONTEND = PLUGIN / "web-frontend/package.json"
BACKEND = PLUGIN / "backend/pyproject.toml"


def versions(root: Path) -> list[str]:
    """Read the plugin, frontend and backend versions independently."""
    return [
        json.loads((root / MANIFEST).read_text())["version"],
        json.loads((root / FRONTEND).read_text())["version"],
        tomllib.loads((root / BACKEND).read_text())["project"]["version"],
    ]


class ReleaseTests(unittest.TestCase):
    """Exercise release preparation on a copy of the packaged manifests."""

    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for file in (MANIFEST, FRONTEND, BACKEND):
            (self.root / file).parent.mkdir(parents=True, exist_ok=True)
            (self.root / file).write_bytes(file.read_bytes())
        self.log = self.root / CHANGELOG
        self.log.write_text(f"# Changelog\n\n{MARKER}\n\n## v0.0.1 (2026-01-01)\n")

    def test_versions_and_commit_body(self) -> None:
        prepare_release(self.root, "1.2.3", NOTES + "\n\n")
        self.assertEqual(versions(self.root), ["1.2.3"] * 3)
        history = self.log.read_text()
        self.assertRegex(history, r"## v1\.2\.3 \(\d{4}-\d{2}-\d{2}\)")
        self.assertIn(f"\n\n{NOTES}\n\n## v0.0.1", history)

    def test_invalid_release_leaves_files_unchanged(self) -> None:
        initial = versions(self.root)
        for version, notes in [("v1.2.3", NOTES), ("0.0.1", NOTES), ("1.2.3", " ")]:
            with self.subTest(version=version), self.assertRaises(ValueError):
                prepare_release(self.root, version, notes)
        self.log.write_text("")
        with self.assertRaises(ValueError):
            prepare_release(self.root, "1.2.3", NOTES)
        self.assertEqual(versions(self.root), initial)

    def test_inconsistent_manifests(self) -> None:
        (self.root / FRONTEND).write_text('{"version": "invalid"}')
        initial = versions(self.root)
        with self.assertRaises(ValueError):
            prepare_release(self.root, "1.2.3", NOTES)
        self.assertEqual(versions(self.root), initial)

    def test_archive_layout(self) -> None:
        version = versions(Path.cwd())[0]
        name = f"baserow-oidc-{version}"
        subprocess.run(["bash", "scripts/package.sh"], check=True)
        with tarfile.open(f"dist/{name}.tar.gz", "r:gz") as archive:
            archive.extractall(self.root, filter="data")
        root = self.root / name
        self.assertEqual(list(self.root.glob("*/plugins/*/")), [root / PLUGIN])
        self.assertEqual(versions(root), [version] * 3)
        backend = root / PLUGIN / "backend/src/baserow_oidc"
        frontend = root / PLUGIN / "web-frontend/modules/baserow-oidc"
        self.assertTrue((backend / "migrations/0001_initial.py").is_file())
        self.assertTrue((frontend / "module.js").is_file())
        self.assertFalse(list(root.rglob("tests")))
