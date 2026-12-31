"""Bounded subprocess IPC demonstration. Not an OS security sandbox."""
import json, subprocess,sys
from pathlib import Path
ALLOWED={"telemetry_invalid","regression","disclosure_pressure",None}
def evaluate(previous,current):
    data=json.dumps({"previous":previous,"current":current},separators=(",",":")).encode()
    if len(data)>4096: return None
    try:
        r=subprocess.run([sys.executable,"-I","-B",str(Path(__file__).with_name("worker.py").resolve())],input=data,capture_output=True,timeout=2,env={},check=True)
        if len(r.stdout)>512: return None
        out=json.loads(r.stdout)
        if set(out)=={"event"} and out["event"] in ALLOWED: return out["event"]
    except (subprocess.SubprocessError,ValueError,TypeError,OSError): return None
    return None
