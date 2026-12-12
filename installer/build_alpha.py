"""Build an unsigned source-only alpha from committed files; requires Git."""
import argparse
import hashlib
import io
import re
import subprocess
from pathlib import Path
from zipfile import ZipFile

def package(output):
    output = Path(output).absolute()
    if output.suffix.lower() != ".zip":
        raise ValueError("Use a new .zip output")
    manifest = output.with_suffix(".zip.sha256")
    if output.exists() or manifest.exists():
        raise FileExistsError("Refusing overwrite")
    root = Path(__file__).resolve().parents[1]
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args])
    commit = git("rev-parse", "--verify", "HEAD").decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Unexpected commit identifier")
    paths = ["nitroguard", "guard", "tests", "contracts", "README.md", "INICIAR.cmd", "VALIDAR.cmd",
             "docs/readiness-01.md", "docs/ARCHITECTURE.md"]
    blob = git("archive", "--format=zip", "--prefix=NitroGameGuard-alpha/", commit, "--", *paths)
    with ZipFile(io.BytesIO(blob)) as z:
        for entry in z.infolist():
            if entry.is_dir():
                continue
            rel = entry.filename.removeprefix("NitroGameGuard-alpha/")
            allowed = rel in paths[4:] or (rel.startswith(("nitroguard/", "guard/", "tests/")) and rel.endswith(".py")) or (rel.startswith("contracts/") and rel.endswith((".json", ".md"))) or rel == "tests/hardware/README.md"
            if not allowed or (entry.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("Unexpected archive member")
    digest = hashlib.sha256(blob).hexdigest()
    with output.open("xb") as f:
        f.write(blob)
    with manifest.open("x", encoding="ascii") as f:
        f.write(digest + "\n")
    return digest, commit

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output")
    args = parser.parse_args()
    digest, commit = package(args.output)
    print("UNSIGNED experimental source archive; not a trusted installer.")
    print("SHA-256:", digest, "commit:", commit)
