from pathlib import Path
from tempfile import TemporaryDirectory
from secrets import token_bytes
from cipherfort.kernel import *
from cipherfort.agents import *
def fixture():
    n=256
    a=Manifest("v1","synthetic-price",tuple(range(n)),(("web",tuple(s&3 for s in range(n))),("api",tuple((s>>2)&3 for s in range(n)))))
    bmap=tuple((i+77)%n for i in range(n))
    b=Manifest("v2","synthetic-price",bmap,(("web",tuple((s>>4)&3 for s in bmap)),("api",tuple((s>>6)&3 for s in bmap))))
    cert=Migration(a.version,b.version,a.fingerprint,b.fingerprint,tuple((s-77)%n for s in range(n)))
    return a,b,cert
def main():
    a,b,cert=fixture()
    with TemporaryDirectory() as d:
        auth=Authority(token_bytes(32))
        kernel=Kernel(Path(d)/"ledger.db",(a,b),16,173,token_bytes(32),auth)
        admin=auth.issue("owner",a.asset,"admin")
        read=auth.issue("customer",a.asset,"read")
        kernel.initialize(admin,"v1")
        swarm=Swarm()
        print("v1 web/api:",kernel.release(read,"v1","web"),kernel.release(read,"v1","api"))
        kernel.stage(admin,cert)
        print("v2 web/api:",kernel.release(read,"v2","web"),kernel.release(read,"v2","api"))
        kernel.finalize(admin,"v2")
        print("state:",kernel.audit(admin))
        swarm.tick(Snapshot(**kernel.telemetry(admin)))
        for _ in range(3): kernel.release(read,"v2","web")
        print("autonomous advisory:",swarm.tick(Snapshot(**kernel.telemetry(admin))))
if __name__=="__main__": main()
