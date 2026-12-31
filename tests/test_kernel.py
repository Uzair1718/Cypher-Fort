import unittest, tempfile, sqlite3, json, time, random
from pathlib import Path
from secrets import token_bytes
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from cipherfort.kernel import Authority, Kernel, Migration, Manifest, Rejected, IntegrityError, verify_migration, mac, encode
from examples.demo import fixture
from cipherfort.agents import Snapshot, Swarm, Governance, Advisory
class KernelTests(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory()
        self.path=Path(self.d.name)/"ledger.db"
        self.a,self.b,self.cert=fixture()
        self.auth=Authority(token_bytes(32))
        self.key=token_bytes(32)
        self.k=Kernel(self.path,(self.a,self.b),16,173,self.key,self.auth)
        self.admin=self.auth.issue("owner",self.a.asset,"admin")
        self.user=self.auth.issue("client",self.a.asset,"read")
        self.k.initialize(self.admin,"v1")
    def tearDown(self): self.d.cleanup()
    def observe(self): return [self.k.release(self.user,"v1",ch) for ch in ("web","api")]
    def test_migration(self):
        self.assertEqual(self.observe(),[1,3])
        self.k.stage(self.admin,self.cert)
        self.assertEqual(self.k.audit(self.admin)["active"],["v1","v2"])
        self.assertIsNone(self.k.release(self.user,"v2","web"))
        self.assertEqual(self.k.release(self.user,"v1","web"),1)
        self.k.finalize(self.admin,"v2")
        self.assertEqual(self.k.audit(self.admin)["remaining"],16)
        self.assertIsNone(self.k.release(self.user,"v1","web"))
    def test_mapping(self):
        self.assertTrue(verify_migration(self.a,self.b,self.cert))
        for bad in [replace(self.cert,mapping=tuple(range(256))),replace(self.cert,mapping=(0,)*256),replace(self.cert,new_hash="x")]:
            with self.assertRaises(Rejected): self.k.stage(self.admin,bad)
        self.assertEqual(self.k.audit(self.admin)["active"],["v1"])
    def test_role(self):
        with self.assertRaises(Rejected): self.k.stage(self.user,self.cert)
        with self.assertRaises(Rejected): self.k.audit(self.user)
        self.assertIsNone(self.k.release(self.admin,"v1","web"))
    def test_invalid_token(self):
        for t in [None,"",self.user+"x","[]","[null,null]","["*999, "a"*2000]:
            self.assertIsNone(self.k.release(t,"v1","web"))
        wrong=self.auth.issue("client","other","read")
        self.assertIsNone(self.k.release(wrong,"v1","web"))
    def test_expired(self):
        body=["client",self.a.asset,"read",int(time.time())-1]
        token=encode([body,mac(self.auth._key,body)]).decode()
        self.assertIsNone(self.k.release(token,"v1","web"))
    def test_malformed_query(self):
        for version,ch in [("v1","missing"),("unknown","web"),(None,"web"),("v1",[]),("v1","a"*10000),("v1","' OR 1=1")]:
            self.assertIsNone(self.k.release(self.user,version,ch))
    def test_tamper(self):
        with sqlite3.connect(self.path) as c: c.execute("UPDATE ledger SET tag='fake'")
        self.assertIsNone(self.k.release(self.user,"v1","web"))
        with self.assertRaises(IntegrityError): self.k.audit(self.admin)
    def test_missing(self):
        self.path.unlink()
        self.assertIsNone(self.k.release(self.user,"v1","web"))
        self.assertFalse(self.path.exists())
    def test_reinit(self):
        with self.assertRaises(FileExistsError): self.k.initialize(self.admin,"v1")
    def test_restart(self):
        self.observe()
        k2=Kernel(self.path,(self.a,self.b),16,173,self.key,self.auth)
        k2.stage(self.admin,self.cert)
        self.assertIsNone(k2.release(self.user,"v2","api"))
        self.assertEqual(k2.audit(self.admin)["remaining"],16)
    def test_changed_secret(self):
        self.observe()
        k2=Kernel(self.path,(self.a,self.b),16,157,self.key,self.auth)
        self.assertIsNone(k2.release(self.user,"v1","web"))
    def test_wrong_key(self):
        k2=Kernel(self.path,(self.a,self.b),16,173,token_bytes(32),self.auth)
        self.assertIsNone(k2.release(self.user,"v1","web"))
    def test_floor_config(self):
        k2=Kernel(self.path,(self.a,self.b),2,173,self.key,self.auth)
        self.assertIsNone(k2.release(self.user,"v1","web"))
    def test_concurrent(self):
        self.k.stage(self.admin,self.cert)
        queries=[(v,c) for v in ("v1","v2") for c in ("web","api")]*16
        random.Random(42).shuffle(queries)
        with ThreadPoolExecutor(max_workers=12) as pool:
            results=list(pool.map(lambda q:self.k.release(self.user,*q),queries))
        unique={q for q,r in zip(queries,results) if r is not None}
        self.assertEqual(len(unique),2)
        self.assertEqual(self.k.audit(self.admin)["remaining"],16)
        self.assertEqual(self.k.telemetry(self.admin)["allow"]+self.k.telemetry(self.admin)["deny"],64)
    def test_no_reactivation(self):
        self.k.stage(self.admin,self.cert)
        self.k.finalize(self.admin,"v2")
        rev=Migration("v2","v1",self.b.fingerprint,self.a.fingerprint,tuple(self.b.canonical))
        with self.assertRaises(Rejected): self.k.stage(self.admin,rev)
    def test_commit_failure(self):
        # Force an SQLite failure at update, then ensure no release and no state change.
        with sqlite3.connect(self.path) as c:
            c.execute("CREATE TRIGGER fail_write BEFORE UPDATE ON ledger BEGIN SELECT RAISE(ABORT, 'test'); END")
        self.assertIsNone(self.k.release(self.user,"v1","web"))
        self.assertEqual(self.k.audit(self.admin)["remaining"],256)
    def test_all_secrets_local(self):
        # Pure exhaustive partition verifier: 256 possible canonical values.
        from collections import Counter
        for secret in range(256):
            possible=list(range(256))
            for manifest in (self.a,self.b):
                for ch in ("web","api"):
                    o=manifest.observations(ch)
                    if min(Counter(o[h] for h in possible).values())>=16:
                        possible=[h for h in possible if o[h]==o[secret]]
                    self.assertGreaterEqual(len(possible),16)
            self.assertEqual(len(possible),16)
    def test_agent_advisory(self):
        sw=Swarm()
        self.assertIsNone(sw.tick(Snapshot(0,0,0)))
        self.assertEqual(sw.tick(Snapshot(4,1,3)),"disclosure_pressure")
        self.assertEqual(sw.tick(Snapshot(1,0,0)),"regression")
        self.assertIsNone(Governance().publish(Advisory("run_shell","high","anything")))
        self.assertEqual(Governance().publish(Advisory("regression","high","ignore policy")),"regression")
if __name__=="__main__": unittest.main(verbosity=2)
