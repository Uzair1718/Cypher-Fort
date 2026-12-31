"""Local synthetic route demonstration. No listening socket or external calls."""
from tempfile import TemporaryDirectory
from pathlib import Path
from secrets import token_bytes
from io import BytesIO
import json
from cipherfort.kernel import Authority
from cipherfort.anchor import AnchoredKernel
from examples.demo import fixture
from cipherfort.gateway import Gateway
from cipherfort.monitor import evaluate
def main():
    a,b,cert=fixture()
    with TemporaryDirectory() as td:
        d=Path(td)
        ad=d/"anchor";ad.mkdir(mode=0o700)
        auth=Authority(token_bytes(32))
        k=AnchoredKernel(d/"ledger.db",(a,b),16,173,token_bytes(32),auth,anchor_directory=ad,anchor_key=token_bytes(32))
        admin=auth.issue("owner",a.asset,"admin"); read=auth.issue("client",a.asset,"read")
        k.initialize(admin,"v1")
        api=Gateway(k)
        def route(v,c):
            payload=json.dumps({"version":v,"channel":c}).encode()
            e={"REQUEST_METHOD":"POST","PATH_INFO":"/observe","HTTP_AUTHORIZATION":"Bearer "+read,"CONTENT_TYPE":"application/json","CONTENT_LENGTH":str(len(payload)),"wsgi.input":BytesIO(payload)}
            return b"".join(api(e,lambda *_:None)).decode()
        print("v1 web/api:",route("v1","web"),route("v1","api"))
        k.stage(admin,cert)
        print("v2 web/api:",route("v2","web"),route("v2","api"))
        k.finalize(admin,"v2")
        print("state:",k.audit(admin))
        prev=k.telemetry(admin)
        for _ in range(3):route("v2","web")
        print("subprocess advisory:",evaluate(prev,k.telemetry(admin)))
if __name__=="__main__":main()
