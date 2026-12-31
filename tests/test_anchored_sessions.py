import shutil,sqlite3,tempfile,unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from secrets import token_bytes
from unittest.mock import patch
from cipherfort.anchor import LocalAnchor
from cipherfort.anchored_sessions import AnchoredSessionAuthority
from cipherfort.counter_anchor import CounterAnchor
from cipherfort.kernel import IntegrityError,Rejected
from tests.test_counter_anchor import SimulatedIndependentCounter
from tests.test_transport import PairClient

class AnchoredSessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.d=self.root/"anchor";self.d.mkdir(mode=0o700)
        self.key=token_bytes(32);self.anchor_key=token_bytes(32);self.now=1000
        self.anchor=LocalAnchor(self.d,self.anchor_key,["session-test"])
        self.a=self.new();self.a.initialize()
    def new(self,anchor=None):
        return AnchoredSessionAuthority(self.root/"sessions.db",self.key,clock=lambda:self.now,max_sessions=4,anchor=anchor or self.anchor)
    def token(self,subject="reader",role="read"):
        return self.a.issue(subject,"asset",role)
    def snapshot(self):
        dest=self.root/"backup.db"
        with sqlite3.connect(self.a.path) as src,sqlite3.connect(dest) as dst:src.backup(dst)
        return dest
    def deny(self,token,role="read"):
        with self.assertRaises(Rejected):self.a.check(token,"asset",role)
    def test_scope_restart_expiry(self):
        t=self.token();self.new().check(t,"asset","read")
        self.deny(t,"admin")
        with self.assertRaises(Rejected):self.a.check(t,"other","read")
        self.now+=120;self.deny(t)
    def test_revocation_restore(self):
        t=self.token();backup=self.snapshot();self.a.revoke(t);self.deny(t)
        shutil.copyfile(backup,self.a.path);self.deny(t)
        with self.assertRaises(Rejected):self.token()
    def test_subject_revocation_restore(self):
        t=self.token();other=self.token("other");backup=self.snapshot()
        self.a.revoke_subject("reader","asset");self.deny(t);self.a.check(other,"asset","read")
        shutil.copyfile(backup,self.a.path);self.deny(t);self.deny(other)
    def test_signed_row_deletion(self):
        t=self.token();self.token("other")
        with sqlite3.connect(self.a.path) as c:c.execute("DELETE FROM sessions WHERE subject='other'")
        self.deny(t)
    def test_old_signed_row_reinsert(self):
        t=self.token()
        with sqlite3.connect(self.a.path) as c:row=c.execute("SELECT * FROM sessions").fetchone()
        self.a.revoke(t)
        with sqlite3.connect(self.a.path) as c:c.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",row)
        self.deny(t)
    def test_metadata_tamper(self):
        t=self.token()
        with sqlite3.connect(self.a.path) as c:c.execute("UPDATE session_meta SET seq=0")
        self.deny(t)
    def test_missing_anchor(self):
        t=self.token();self.anchor.path.unlink();self.deny(t)
        with self.assertRaises(IntegrityError):self.a.initialize()
    def test_missing_database(self):
        t=self.token();self.a.path.unlink();self.deny(t)
        with self.assertRaises(IntegrityError):self.a.initialize()
    def test_pending_revocation_commit_failure(self):
        t=self.token()
        with patch.object(self.anchor,"commit",side_effect=IntegrityError("crash")):
            with self.assertRaises(Rejected):self.a.revoke(t)
        self.deny(t)
        self.assertIsNone(self.anchor.read()["pending"])
    def test_pending_prepare_failure(self):
        t=self.token();original=self.anchor.prepare
        def lost_reply(before,after):
            original(before,after);raise IntegrityError("lost reply")
        with patch.object(self.anchor,"prepare",side_effect=lost_reply):
            with self.assertRaises(Rejected):self.a.revoke(t)
        self.a.check(t,"asset","read")
        self.assertIsNone(self.anchor.read()["pending"])
    def test_capacity_concurrent(self):
        def issue(i):
            try:return self.token(str(i))
            except Rejected:return None
        with ThreadPoolExecutor(max_workers=8) as pool:tokens=list(pool.map(issue,range(12)))
        good=[t for t in tokens if t];self.assertEqual(len(good),4)
        for t in good:self.a.check(t,"asset","read")
    def test_combined_disk_rollback(self):
        self.a.path.unlink();self.anchor.path.unlink()
        self.anchor=CounterAnchor(self.d,self.anchor_key,["session-test"],SimulatedIndependentCounter(),7)
        self.a=self.new();self.a.initialize()
        t=self.token();backup=self.snapshot();old=self.anchor.path.read_bytes()
        self.a.revoke(t)
        shutil.copyfile(backup,self.a.path);self.anchor.path.write_bytes(old)
        self.deny(t)
    def test_actual_rpc(self):
        self.a=self.new(PairClient(self.anchor))
        t=self.token();backup=self.snapshot();self.a.revoke(t)
        shutil.copyfile(backup,self.a.path);self.deny(t)
    def test_no_token_on_failed_commit(self):
        with patch.object(self.anchor,"commit",side_effect=IntegrityError("crash")):
            with self.assertRaises(Rejected):self.token()
        t=self.token();self.a.check(t,"asset","read")
