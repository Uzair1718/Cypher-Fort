import unittest,tempfile,sqlite3,io,json,shutil
from pathlib import Path
from secrets import token_bytes
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from cipherfort.kernel import Authority,IntegrityError
from cipherfort.anchor import AnchoredKernel
from examples.demo import fixture
from cipherfort.gateway import Gateway,DENIED
from cipherfort.monitor import evaluate

class AnchorTests(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory()
        root=Path(self.d.name)
        self.db=root/"ledger.db"
        self.ad=root/"anchor"
        self.ad.mkdir(mode=0o700)
        self.a,self.b,self.cert=fixture()
        self.auth=Authority(token_bytes(32))
        self.state_key=token_bytes(32)
        self.anchor_key=token_bytes(32)
        self.k=self.new_kernel()
        self.admin=self.auth.issue("owner",self.a.asset,"admin")
        self.read=self.auth.issue("client",self.a.asset,"read")
        self.k.initialize(self.admin,"v1")
    def new_kernel(self):
        return AnchoredKernel(self.db,(self.a,self.b),16,173,self.state_key,self.auth,anchor_directory=self.ad,anchor_key=self.anchor_key)
    def tearDown(self): self.d.cleanup()
    def test_rollback_detected(self):
        backup=Path(self.d.name)/"snapshot.db"
        with sqlite3.connect(self.db) as s,sqlite3.connect(backup) as t:s.backup(t)
        self.assertEqual(self.k.release(self.read,"v1","web"),1)
        shutil.copyfile(backup,self.db)
        self.assertIsNone(self.k.release(self.read,"v1","web"))
        with self.assertRaises(IntegrityError):self.k.audit(self.admin)
    def test_restart_valid(self):
        self.assertEqual(self.k.release(self.read,"v1","web"),1)
        self.assertEqual(self.new_kernel().audit(self.admin)["remaining"],64)
    def test_pending_commit_recovery(self):
        with patch.object(self.k.anchor,"commit",side_effect=IntegrityError("simulated interruption")):
            self.assertIsNone(self.k.release(self.read,"v1","web"))
        self.assertIsNotNone(self.k.anchor.read()["pending"])
        k=self.new_kernel()
        self.assertEqual(k.audit(self.admin)["remaining"],64)
        self.assertIsNone(k.anchor.read()["pending"])
        self.assertEqual(k.release(self.read,"v1","web"),1)
    def test_pending_rollback_recovery(self):
        original=self.k.anchor.prepare
        def fail_after_prepare(before,after):
            original(before,after)
            raise IntegrityError("simulated interruption")
        with patch.object(self.k.anchor,"prepare",side_effect=fail_after_prepare):
            self.assertIsNone(self.k.release(self.read,"v1","web"))
        self.assertIsNotNone(self.k.anchor.read()["pending"])
        self.assertEqual(self.new_kernel().audit(self.admin)["remaining"],256)
    def test_missing_anchor(self):
        self.k.anchor.path.unlink()
        self.assertIsNone(self.k.release(self.read,"v1","web"))
        self.assertFalse(self.k.anchor.path.exists())
    def test_invalid_anchor(self):
        self.k.anchor.path.write_text('{"fake":true}')
        self.assertIsNone(self.k.release(self.read,"v1","web"))
    def test_anchor_symlink(self):
        self.k.anchor.path.unlink()
        target=Path(self.d.name)/"target"
        target.write_text("not an anchor")
        self.k.anchor.path.symlink_to(target)
        self.assertIsNone(self.k.release(self.read,"v1","web"))
        self.assertEqual(target.read_text(),"not an anchor")
    def test_concurrent_anchor(self):
        self.k.stage(self.admin,self.cert)
        q=[("v1","web"),("v2","web"),("v1","api"),("v2","api")]*8
        with ThreadPoolExecutor(max_workers=8) as pool:
            outputs=list(pool.map(lambda v:self.k.release(self.read,*v),q))
        self.assertEqual(len({v for v,o in zip(q,outputs) if o is not None}),2)
        self.assertEqual(self.k.audit(self.admin)["remaining"],16)
        self.assertIsNone(self.k.anchor.read()["pending"])
    def test_migration_anchor(self):
        self.k.release(self.read,"v1","web")
        self.k.release(self.read,"v1","api")
        self.k.stage(self.admin,self.cert)
        self.assertIsNone(self.k.release(self.read,"v2","api"))
        self.k.finalize(self.admin,"v2")
        self.assertEqual(self.new_kernel().audit(self.admin)["remaining"],16)
    def call_api(self,payload,token=None,method="POST",path="/observe",content="application/json",length=None):
        data=payload if isinstance(payload,bytes) else json.dumps(payload).encode()
        res=[]
        env={"REQUEST_METHOD":method,"PATH_INFO":path,"HTTP_AUTHORIZATION":"Bearer "+(token or self.read),"CONTENT_TYPE":content,"CONTENT_LENGTH":str(len(data)) if length is None else length,"wsgi.input":io.BytesIO(data)}
        body=b"".join(Gateway(self.k)(env,lambda status,headers:res.append((status,dict(headers)))))
        self.assertEqual(res[0][0],"200 OK")
        self.assertEqual(int(res[0][1]["Content-Length"]),len(body))
        self.assertEqual(res[0][1]["Cache-Control"],"no-store")
        return body
    def test_gateway_allow_and_deny_same_length(self):
        good=self.call_api({"version":"v1","channel":"web"})
        bad=self.call_api({"version":"v1","channel":"web"},token="invalid")
        self.assertEqual(good,b'{"ok":1,"value":"00001"}')
        self.assertEqual(bad,DENIED)
        self.assertEqual(len(good),len(bad))
    def test_gateway_input(self):
        for x in [b"[",b'{"version":"v1","channel":[]}',b"x"*513,{"version":"v1","channel":"web","admin":True},{"version":"unknown","channel":"web"}]:
            self.assertEqual(self.call_api(x),DENIED)
        self.assertEqual(self.call_api({"version":"v1","channel":"web"},path="/admin"),DENIED)
        self.assertEqual(self.call_api({"version":"v1","channel":"web"},method="GET"),DENIED)
        self.assertEqual(self.call_api({"version":"v1","channel":"web"},length="999999999"),DENIED)
        self.assertEqual(self.k.audit(self.admin)["remaining"],256)
    def test_abstract_model(self):
        from scripts.model_check import verify
        self.assertEqual(verify(),(104,169))
    def test_monitor_subprocess(self):
        st={"seq":0,"allow":0,"deny":0}
        self.assertEqual(evaluate(st,{"seq":4,"allow":1,"deny":3}),"disclosure_pressure")
        self.assertIsNone(evaluate(st,{"seq":2,"allow":1,"deny":1,"secret":173}))
        self.assertIsNone(evaluate(st,{"seq":1,"allow":0,"deny":"run shell"}))
if __name__=="__main__":unittest.main()
