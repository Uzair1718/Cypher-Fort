import tempfile,unittest,sqlite3,shutil
from pathlib import Path
from secrets import token_bytes
from unittest.mock import patch
from cipherfort.counter_anchor import CounterAnchor,TPMCounter
from cipherfort.anchor import AnchoredKernel,LocalAnchor
from cipherfort.kernel import Authority,IntegrityError
from cipherfort.anchor_service import dispatch
from examples.demo import fixture

class SimulatedIndependentCounter:
    """Testing only; outside rollback snapshot but not persistent hardware."""
    def __init__(self,value=7):self.value=value
    def read(self):return self.value
    def advance(self,expected):
        if self.value!=expected:raise IntegrityError("changed")
        self.value+=1;return self.value

class CounterTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.d=self.root/"anchor";self.d.mkdir(mode=0o700)
        self.counter=SimulatedIndependentCounter();self.key=token_bytes(32)
        self.anchor=self.new()
        self.old=[0,"a"*64];self.new_record=[1,"b"*64]
    def new(self):return CounterAnchor(self.d,self.key,["synthetic-asset"],self.counter,7)
    def boot(self):
        with self.anchor.locked():self.anchor.bootstrap(self.old)
    def test_epoch_bootstrap_and_commit(self):
        self.boot();self.assertEqual(self.counter.value,8)
        with self.anchor.locked():
            self.anchor.prepare(self.old,self.new_record);self.anchor.commit(self.new_record)
            self.assertEqual(self.anchor.read()["current"],self.new_record)
        self.assertEqual(self.counter.value,10)
    def test_combined_disk_rollback(self):
        a,b,cert=fixture();auth=Authority(token_bytes(32))
        k=AnchoredKernel(self.root/"ledger",(a,b),16,173,token_bytes(32),auth,anchor_directory=self.d,anchor_key=self.key)
        k.anchor=self.anchor
        admin=auth.issue("admin",a.asset,"admin");r=auth.issue("client",a.asset,"read")
        k.initialize(admin,"v1")
        old_anchor=self.anchor.path.read_bytes()
        db_snapshot=self.root/"backup"
        with sqlite3.connect(k.path) as src,sqlite3.connect(db_snapshot) as dst:src.backup(dst)
        self.assertEqual(k.release(r,"v1","web"),1)
        self.anchor.path.write_bytes(old_anchor);shutil.copyfile(db_snapshot,k.path)
        self.assertIsNone(k.release(r,"v1","web"))
        with self.assertRaises(IntegrityError):k.audit(admin)
    def test_deleted_anchor_cannot_rebootstrap(self):
        self.boot();self.anchor.path.unlink()
        with self.anchor.locked(),self.assertRaises(IntegrityError):self.anchor.bootstrap(self.old)
    def test_crash_between_increment_and_write_halts(self):
        self.boot()
        with self.anchor.locked(),patch.object(LocalAnchor,"write",side_effect=IntegrityError("crash")):
            with self.assertRaises(IntegrityError):self.anchor.prepare(self.old,self.new_record)
        self.assertEqual(self.counter.value,9)
        with self.anchor.locked(),self.assertRaises(IntegrityError):self.anchor.read()
    def test_uncertain_counter_advance_halts(self):
        self.boot()
        def uncertain(expected):
            self.counter.value+=1;raise TimeoutError()
        with self.anchor.locked(),patch.object(self.counter,"advance",side_effect=uncertain):
            with self.assertRaises(IntegrityError):self.anchor.prepare(self.old,self.new_record)
        with self.anchor.locked(),self.assertRaises(IntegrityError):self.anchor.read()
    def test_pending_valid_recovery(self):
        self.boot()
        with self.anchor.locked():self.anchor.prepare(self.old,self.new_record)
        with self.new().locked():
            self.new().settle(self.new_record)
            self.assertEqual(self.new().read()["pending"],None)
    def test_counter_unavailable(self):
        self.boot()
        with patch.object(self.counter,"read",side_effect=OSError()),self.assertRaises(IntegrityError):self.anchor.read()
    def test_counter_jump_rejected(self):
        self.boot();self.counter.value+=10
        with self.assertRaises(IntegrityError):self.anchor.read()
    def test_wrong_configuration_epoch_rejected(self):
        self.boot()
        wrong=CounterAnchor(self.d,self.key,["synthetic-asset"],self.counter,6)
        with self.assertRaises(IntegrityError):wrong.read()
    def test_authenticated_rpc_compatibility(self):
        with self.anchor.locked():
            self.assertEqual(dispatch(self.anchor,{"op":"bootstrap","args":[self.old]}),(False,None))
            dispatch(self.anchor,{"op":"prepare","args":[self.old,self.new_record]})
            dispatch(self.anchor,{"op":"commit","args":[self.new_record]})
            self.assertEqual(self.anchor.read()["current"],self.new_record)

class TPMAdapterUnitTests(unittest.TestCase):
    def setUp(self):
        self.tpm=TPMCounter.__new__(TPMCounter)
    def test_decode_nv_bytes(self):
        with patch.object(self.tpm,"_run",return_value=(123).to_bytes(8,"big")) as call:
            self.assertEqual(self.tpm.read(),123)
            call.assert_called_once_with("tpm2_nvread",["-s","8","-o","/dev/stdout"])
    def test_reject_invalid_length(self):
        with patch.object(self.tpm,"_run",return_value=b"bad"),self.assertRaises(IntegrityError):self.tpm.read()
    def test_advance_reads_before_after(self):
        with patch.object(self.tpm,"read",side_effect=[12,13]),patch.object(self.tpm,"_run") as run:
            self.assertEqual(self.tpm.advance(12),13)
            run.assert_called_once_with("tpm2_nvincrement",[])
    def test_wrong_epoch_does_not_increment(self):
        with patch.object(self.tpm,"read",return_value=13),patch.object(self.tpm,"_run") as run:
            with self.assertRaises(IntegrityError):self.tpm.advance(12)
            run.assert_not_called()
