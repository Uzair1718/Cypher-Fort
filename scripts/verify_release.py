"""Fail if even one test is skipped. This is a test gate, not certification."""
import sys,unittest
from pathlib import Path
from hashlib import sha256

def main():
    root=Path(__file__).resolve().parents[1]
    for line in (root/"SHA256SUMS").read_text().splitlines():
        expected,name=line.split("  ",1)
        path=root/name
        if not path.is_file() or sha256(path.read_bytes()).hexdigest()!=expected:
            print("Integrity gate failed:",name,file=sys.stderr);return 2
    suite=unittest.defaultTestLoader.discover(str(root/"tests"),pattern="test_*.py",top_level_dir=str(root))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or result.skipped or result.expectedFailures:
        print("RELEASE TEST GATE BLOCKED: failures, skips or expected failures",file=sys.stderr);return 1
    print("RELEASE TEST GATE PASSED (not deployment or certification approval)")
    return 0
if __name__=="__main__":raise SystemExit(main())
