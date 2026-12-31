"""One-shot monitoring helper. No credentials or protected values in valid IPC messages."""
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from cipherfort.agents import Snapshot,Swarm
def main():
    raw=sys.stdin.buffer.read(4097)
    if len(raw)>4096: return 2
    try:
        obj=json.loads(raw)
        if set(obj)!={"previous","current"}: return 2
        s=Swarm()
        for v in (obj["previous"],obj["current"]):
            if not isinstance(v,dict) or set(v)!={"seq","allow","deny"} or any(type(x) is not int or not 0<=x<2**63 for x in v.values()): return 2
            event=s.tick(Snapshot(**v))
        sys.stdout.write(json.dumps({"event":event}))
        return 0
    except (ValueError,TypeError,KeyError,RecursionError): return 2
if __name__=="__main__": raise SystemExit(main())
