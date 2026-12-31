"""Refresh deterministic source checksums, excluding generated files."""
from hashlib import sha256
from pathlib import Path
root = Path(__file__).resolve().parents[1]
allowed = {".github", "cipherfort", "tests", "examples", "scripts", "docs", "deploy"}
paths = [
    p for p in root.rglob("*")
    if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
    and (p.relative_to(root).parts[0] in allowed or p.name in {
        "README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md", ".gitignore", "pyproject.toml"
    } and p.parent == root)
]
(root/"SHA256SUMS").write_text("".join(f"{sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root).as_posix()}\n" for p in sorted(paths)))
