"""Exercise the read-only input mode with a disposable synthetic source on Windows."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(os.name == "nt", "Windows PowerShell backup")
class ExistingKeysTest(unittest.TestCase):
    def test_missing_input_stops_before_cache_or_staging(self):
        with tempfile.TemporaryDirectory(prefix="chatlog input fixture ") as name:
            root = Path(name)
            scripts = root / "scripts"
            scripts.mkdir()
            script = scripts / "backup_wechat_databases.ps1"
            shutil.copyfile(Path(__file__).with_name(script.name), script)
            # The preflight checks these paths. Neither file is executable.
            (scripts / "export_wechat_history.go").touch()
            go = root / "go" / "bin" / "go.exe"
            go.parent.mkdir(parents=True)
            go.touch()
            source = root / "account"
            archive = source / "BackupFiles" / "fixture" / "Backup.db"
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b"synthetic non-SQLite header")
            config = root / "fixture.json"
            original = json.dumps({"data_dir": str(source)}).encode("utf-8")
            config.write_bytes(original)
            destination = root / "target" / "backup"

            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(script),
                 "-OutputPath", str(destination), "-ConfigPath", str(config),
                 "-ExistingKeysOnly", "-IncludeBackup", "-Delta"],
                env={k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"},
                stdin=subprocess.DEVNULL, capture_output=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"ExistingKeysOnly requires", result.stderr)
            self.assertEqual(config.read_bytes(), original)
            self.assertFalse(destination.parent.exists())


if __name__ == "__main__":
    unittest.main()
