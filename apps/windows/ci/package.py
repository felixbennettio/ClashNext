"""Package the already tested publish tree and verify archive reproducibility."""
import hashlib
import json
import shutil
import sys
import zipfile
from pathlib import Path


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def archive(destination, entries):
    with zipfile.ZipFile(destination, "w") as output:
        for path, name in entries:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with output.open(info, "w") as target, path.open("rb") as source:
                shutil.copyfileobj(source, target)


root, directory, commit = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
directory.mkdir(parents=True, exist_ok=True)
entries = sorted(((p, p.relative_to(root).as_posix()) for p in root.rglob("*") if p.is_file()), key=lambda x: x[1])
for required in ["ClashNext.exe", "ProxyGuard.exe", "cn.exe"]:
    if not (root / required).is_file():
        raise ValueError(f"missing {required}")
if any(p.suffix.lower() in {".key", ".pem", ".pfx", ".p12", ".snk"} for p, _ in entries):
    raise ValueError("unexpected key material in publish tree")
package = directory / f"ClashNext-win-x64-{commit}.zip"
archive(package, entries)
second = directory / "repeat.zip"
archive(second, entries)
digest = sha256(package)
if digest != sha256(second):
    raise ValueError("archive hashes differ")
second.unlink()
metadata = {"commit": commit, "target": "win-x64", "package": package.name, "sha256": digest,
            "files": {name: sha256(path) for path, name in entries}}
(directory / "SHA256.json").write_bytes((json.dumps(metadata, sort_keys=True, indent=2) + "\n").encode())
