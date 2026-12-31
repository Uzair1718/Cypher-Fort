"""Real connected Unix socket pair tests, no address bind/listener needed.
Complements, never substitutes for, the listener and separate-UID acceptance tests.
"""
import os,socket,tempfile,threading,unittest,sqlite3,shutil
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from secrets import token_bytes
from cipherfort.anchor import LocalAnchor
from cipherfort.anchor_service import AnchorHandler,SocketAnchorClient,ServiceAnchoredKernel
from cipherfort.kernel import Authority,IntegrityError
from examples.demo import fixture

class PairClient(SocketAnchorClient):
    def __init__(self,anchor,client_uid=None,server_uid=None):
        super().__init__("/unused",os.getuid() if server_uid is None else server_uid)
        self.server=SimpleNamespace(anchor=anchor,client_uid=os.getuid() if client_uid is None else client_uid)
    @contextmanager
    def locked(self):
        peer,local=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
        def handle():
            with peer:
                AnchorHandler(peer,None,self.server)
        thread=threading.Thread(target=handle,daemon=True);thread.start()
        try:
            with local,self.connected_session(local):yield
        finally:
            thread.join(10)
            if thread.is_alive():raise RuntimeError("handler did not exit")

class PairTests(unittest.TestCase):
    def setUp(self):
        try:
            x,y=socket.socketpair()
            x.close();y.close()
        except OSError:self.skipTest("Unix socketpair unavailable")
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);a=self.root/"anchor";a.mkdir(mode=0o700)
        self.anchor=LocalAnchor(a,token_bytes(32),["pair-test"])
        self.client=PairClient(self.anchor)
    def test_actual_peer_and_commit(self):
        old=[0,"a"*64];new=[1,"b"*64]
        with self.client.locked():
            self.assertFalse(self.client.exists());self.client.bootstrap(old)
            self.client.prepare(old,new);self.client.commit(new)
        with self.client.locked():
            self.client.settle(new)
            with self.assertRaises(IntegrityError):self.client.settle(old)
    def test_actual_reject_wrong_client_uid(self):
        with self.assertRaises(IntegrityError):
            with PairClient(self.anchor,client_uid=os.getuid()+1).locked():pass
    def test_actual_reject_wrong_server_uid(self):
        with self.assertRaises(IntegrityError):
            with PairClient(self.anchor,server_uid=os.getuid()+1).locked():pass
    def test_actual_reject_unknown_operation(self):
        with self.client.locked():
            with self.assertRaises(IntegrityError):self.client._call("reset")
    def test_actual_migration_and_restore(self):
        a,b,cert=fixture();authority=Authority(token_bytes(32))
        k=ServiceAnchoredKernel(self.root/"db",(a,b),16,173,token_bytes(32),authority,anchor_client=self.client)
        admin=authority.issue("owner",a.asset,"admin");reader=authority.issue("reader",a.asset,"read")
        k.initialize(admin,"v1")
        self.assertEqual(k.release(reader,"v1","web"),1)
        self.assertEqual(k.release(reader,"v1","api"),3)
        k.stage(admin,cert);self.assertIsNone(k.release(reader,"v2","web"))
        k.finalize(admin,"v2")
        self.assertEqual(k.audit(admin)["remaining"],16)
        snap=self.root/"backup"
        with sqlite3.connect(k.path) as src,sqlite3.connect(snap) as dst:src.backup(dst)
        k.release(reader,"v2","api")
        shutil.copyfile(snap,k.path)
        with self.assertRaises(IntegrityError):k.audit(admin)
if __name__=="__main__":unittest.main()
