import json
import tomllib

from pathlib import Path

import dzdbgport

ROOT = Path(__file__).resolve().parent.parent.parent


def test_versions_match():
    """The extension restarts a server that is older than itself, so these must change together."""
    version = ".".join(map(str, dzdbgport.VERSION))

    assert json.loads((ROOT / "vscode" / "package.json").read_text("utf-8"))["version"] == version
    assert tomllib.loads((ROOT / "python" / "pyproject.toml").read_text("utf-8"))["tool"]["poetry"]["version"] == version
