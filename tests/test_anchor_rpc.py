import unittest,os,tempfile,threading,shutil,sqlite3
from pathlib import Path
from secrets import token_bytes
from examples.demo import fixture
from cipherfort.kernel import Authority,IntegrityError
from cipherfort.anchor import LocalAnchor
from cipherfort.anchor_service import AnchorServer,SocketAnchorClient,ServiceAnchoredKernel,dispatch,receive,send,MAX_FRAME
from io import BytesIO
from concurrent.futures import ThreadPoolExecutor
class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        root=Path(self.tmp.name); self.db=root/"ledger.db"
        self.ad=root/"anchor";self.ad.mkdir(mode=0o700)
        self.sock=root/"anchor.sock"
        self.a,self.b,self.cert=fixture()
        self.auth=Authority(token_bytes(32))
        self.key=token_bytes(32)
        self.anchor=LocalAnchor(self.ad,token_bytes(32),["test-only"])
        try: self.server=AnchorServer(self.sock,self.anchor,os.getuid())
        except PermissionError:
            self.tmp.cleanup()
            self.skipTest("executor denies Unix socket creation or bind")
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.client=SocketAnchorClient(self.sock,os.getuid())
        self.k=ServiceAnchoredKernel(self.db,(self.a,self.b),16,173,self.key,self.auth,anchor_client=self.client)
        self.admin=self.auth.issue("owner",self.a.asset,"admin")
        self.read=self.auth.issue("reader",self.a.asset,"read")
        self.k.initialize(self.admin,"v1")
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join();self.tmp.cleanup()
    def test_migration(self):
        self.assertEqual(self.k.release(self.read,"v1","web"),1)
        self.assertEqual(self.k.release(self.read,"v1","api"),3)
        self.k.stage(self.admin,self.cert)
        self.assertIsNone(self.k.release(self.read,"v2","api"))
        self.k.finalize(self.admin,"v2")
        self.assertEqual(self.k.audit(self.admin)["remaining"],16)
    def test_wrong_peer(self):
        with self.assertRaises(IntegrityError):
            with SocketAnchorClient(self.sock,os.getuid()+1).locked():pass
    def test_snapshot(self):
        backup=Path(self.tmp.name)/"old.db"
        with sqlite3.connect(self.db) as a,sqlite3.connect(backup) as b:a.backup(b)
        self.assertEqual(self.k.release(self.read,"v1","web"),1)
        shutil.copyfile(backup,self.db)
        self.assertIsNone(self.k.release(self.read,"v1","web"))
    def test_invalid_operations(self):
        with self.assertRaises(IntegrityError):
            with self.client.locked():self.client._call("reset")
        with self.assertRaises(IntegrityError):
            with self.client.locked():self.client.prepare([0,"a"*64],[7,"b"*64])
        self.assertEqual(self.k.audit(self.admin)["remaining"],256)
    def test_concurrent(self):
        self.k.stage(self.admin,self.cert)
        q=[("v1","web"),("v2","web"),("v1","api"),("v2","api")]*4
        with ThreadPoolExecutor(max_workers=4) as pool:
            r=list(pool.map(lambda x:self.k.release(self.read,*x),q))
        self.assertEqual(len({x for x,o in zip(q,r) if o is not None}),2)
        self.assertEqual(self.k.audit(self.admin)["remaining"],16)
    def test_loss_of_service(self):
        self.sock.unlink()
        self.assertIsNone(self.k.release(self.read,"v1","web"))
    def test_requires_session(self):
        with self.assertRaises(IntegrityError):self.client.exists()
class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.anchor=LocalAnchor(self.tmp.name,token_bytes(32),["protocol"])
        self.old=[0,"a"*64];self.new=[1,"b"*64]
    def call(self,op,*args):
        with self.anchor.locked(): return dispatch(self.anchor,{"op":op,"args":list(args)})
    def boot(self): self.call("bootstrap",self.old)
    def test_bootstrap(self):
        self.assertEqual(self.call("exists"),(False,False));self.boot()
        self.assertEqual(self.call("exists"),(False,True))
        with self.assertRaises(IntegrityError):self.boot()
    def test_bootstrap_nonzero(self):
        with self.assertRaises(IntegrityError):self.call("bootstrap",self.new)
    def test_no_reset(self):
        self.boot()
        with self.assertRaises(IntegrityError):self.call("reset")
        self.call("settle",self.old)
    def test_commit_and_old_rejection(self):
        self.boot();self.call("prepare",self.old,self.new);self.call("commit",self.new)
        with self.assertRaises(IntegrityError):self.call("settle",self.old)
        self.call("settle",self.new)
    def test_pending_recovery(self):
        self.boot();self.call("prepare",self.old,self.new);self.call("settle",self.old)
        self.call("prepare",self.old,self.new);self.call("settle",self.new)
        self.call("settle",self.new)
    def test_bad_transition(self):
        self.boot()
        with self.assertRaises(IntegrityError):self.call("prepare",self.old,[7,"b"*64])
        with self.assertRaises(IntegrityError):self.call("commit",self.new)
    def test_malformed_actions(self):
        for req in [None,{"op":[],"args":[]},{"op":"exists","args":{}},{"op":"exists","args":[],"extra":1},{"op":"bootstrap","args":[[True,"a"*64]]},{"op":"bootstrap","args":[[0,"x"*64]]}]:
            with self.subTest(req=req),self.anchor.locked(),self.assertRaises(IntegrityError):dispatch(self.anchor,req)
    def test_round_trip(self):
        stream=BytesIO();send(stream,{"op":"exists","args":[]});stream.seek(0)
        self.assertEqual(receive(stream),{"op":"exists","args":[]})
    def test_frame_limits(self):
        for data in [b"",b"{}",b"{invalid}\n",b"x"*(MAX_FRAME+1)+b"\n"]:
            with self.subTest(data=data[:20]),self.assertRaises(IntegrityError):receive(BytesIO(data))
        with self.assertRaises(IntegrityError):send(BytesIO(),{"x":"a"*MAX_FRAME})
if __name__=="__main__":unittest.main()
