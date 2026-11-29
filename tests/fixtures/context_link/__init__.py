"""A fake context-link binary and the upstream golden ``extract`` output.

``extract_threat_model.json`` is context-link v1.5.0's
testdata/golden/extract_threat_model.json, unchanged (Apache-2.0).
"""

import json
import stat
import sys
from pathlib import Path


FIXTURES = Path(__file__).parent
GOLDEN = FIXTURES / "extract_threat_model.json"
_FAKE = FIXTURES / "fake_context_link.py"


class FakeContextLink:
    """A context-link executable whose behaviour each test configures.

    By default it prints the golden JSON. See fake_context_link.py for the keys
    ``configure`` takes.
    """

    def __init__(self, tmp_path: Path):
        self.dir = tmp_path / "fake-bin"
        self.dir.mkdir()
        self.config_path = self.dir / "config.json"
        self.record_path = self.dir / "record.json"
        if sys.platform == "win32":
            self.binary = self.dir / "context-link.bat"
            self.binary.write_text(
                f'@echo off\r\n"{sys.executable}" -I "{_FAKE}" "{self.config_path}" %*\r\n'
            )
        else:
            self.binary = self.dir / "context-link"
            self.binary.write_text(
                f'#!/bin/sh\nexec "{sys.executable}" -I "{_FAKE}" "{self.config_path}" "$@"\n'
            )
            self.binary.chmod(self.binary.stat().st_mode | stat.S_IXUSR)
        self.configure(stdout_file=str(GOLDEN))

    def configure(self, **config: object) -> None:
        config.setdefault("record_out", str(self.record_path))
        self.config_path.write_text(json.dumps(config), encoding="utf-8")

    @property
    def record(self) -> dict:
        return json.loads(self.record_path.read_text(encoding="utf-8"))
