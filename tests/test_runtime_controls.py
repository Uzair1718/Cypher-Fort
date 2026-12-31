import io,json,os,sqlite3,tempfile,unittest
from pathlib import Path
from secrets import token_bytes
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from cipherfort.kernel import Manifest,Rejected,IntegrityError
from cipherfort.anchor import AnchoredKernel
from cipherfort.anchor_service import DeadlineStream,receive,send
from cipherfort.session_authority import SessionAuthority
from cipherfort.hardened_gateway import HardenedGateway,HoldGate,RateGate,Supervisor
from cipherfort.gateway import DENIED
from examples.demo import fixture
from cipherfort.strict_json import loads
from cipherfort.runtime import private_read,load_config

class TestCandidate(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory();self.addCleanup(self.d.cleanup)
        self.root=Path(self.d.name)
        self.clock=[1_000.]
        self.key=token_bytes(32)
        self.auth=SessionAuthority(self.root/"sessions.db",self.key,lambda:self.clock[0],max_sessions=5)
        self.auth.initialize()
        self.a,self.b,self.cert=fixture()
        self.admin=self.auth.issue("owner",self.a.asset,"admin")
        self.token=self.auth.issue("client",self.a.asset,"read")
        self.anchor=self.root/"anchor";self.anchor.mkdir(mode=0o700)
        self.hold_dir=self.root/"hold";self.hold_dir.mkdir(mode=0o700)
        self.hold=HoldGate(self.hold_dir)
        self.kernel=AnchoredKernel(self.root/"db",(self.a,self.b),16,173,token_bytes(32),self.auth,anchor_directory=self.anchor,anchor_key=token_bytes(32))
        self.kernel.initialize(self.admin,"v1")
        self.g=HardenedGateway(self.kernel,self.hold,RateGate(1000,1000))
    def api(self,payload=b'{"version":"v1","channel":"web"}',**overrides):
        env={"wsgi.url_scheme":"https","REQUEST_METHOD":"POST","PATH_INFO":"/observe","QUERY_STRING":"","CONTENT_TYPE":"application/json","CONTENT_LENGTH":str(len(payload)),"HTTP_AUTHORIZATION":"Bearer "+self.token,"wsgi.input":io.BytesIO(payload)}
        env.update(overrides);hdr=[]
        out=b"".join(self.g(env,lambda status,headers:hdr.append((status,dict(headers)))))
        self.assertEqual(hdr[0][0],"200 OK")
        self.assertEqual(len(out),len(DENIED));self.assertEqual(int(hdr[0][1]["Content-Length"]),len(out))
        self.assertIn("no-store",hdr[0][1]["Cache-Control"]);return out
    def test_session_persist(self):
        SessionAuthority(self.auth.path,self.key,lambda:self.clock[0]).check(self.token,self.a.asset,"read")
    def test_session_role_scope(self):
        for asset,role in [("other","read"),(self.a.asset,"admin")]:
            with self.assertRaises(Rejected):self.auth.check(self.token,asset,role)
    def test_revocation(self):
        self.assertNotEqual(self.api(),DENIED)
        self.auth.revoke(self.token)
        self.assertEqual(self.api(),DENIED)
    def test_revocation_subject(self):
        t=self.auth.issue("client",self.a.asset,"read")
        self.auth.revoke_subject("client",self.a.asset)
        for x in (t,self.token):
            with self.assertRaises(Rejected):self.auth.check(x,self.a.asset,"read")
        self.auth.check(self.admin,self.a.asset,"admin")
    def test_expiry(self):
        self.clock[0]+=121
        self.assertEqual(self.api(),DENIED)
    def test_session_cap(self):
        for _ in range(3):self.auth.issue("client",self.a.asset,"read")
        with self.assertRaises(Rejected):self.auth.issue("client",self.a.asset,"read")
        self.clock[0]+=121
        self.assertTrue(self.auth.issue("client",self.a.asset,"read"))
    def test_tampered_session(self):
        with sqlite3.connect(self.auth.path) as c:c.execute("UPDATE sessions SET role='admin' WHERE subject='client'")
        self.assertEqual(self.api(),DENIED)
        with self.assertRaises(Rejected):self.auth.check(self.token,self.a.asset,"admin")
    def test_no_plaintext_token(self):
        self.assertNotIn(self.token.encode(),self.auth.path.read_bytes())
    def test_missing_session_db(self):
        self.auth.path.unlink()
        self.assertEqual(self.api(),DENIED);self.assertFalse(self.auth.path.exists())
    def test_session_symlink(self):
        original=self.root/"other";self.auth.path.rename(original);self.auth.path.symlink_to(original)
        self.assertEqual(self.api(),DENIED)
    def test_gateway_rejects_malformed(self):
        for data in [b'{"version":"v1","version":"v2","channel":"web"}',b'{"version":"v1","channel":NaN}',b'{"version":"v1","channel":"web","x":2}',b'x'*513,b'{"version":[],"channel":"web"}',b'\xff',b'{}']:
            self.assertEqual(self.api(data),DENIED)
        self.assertEqual(self.kernel.audit(self.admin)["remaining"],256)
    def test_gateway_transport(self):
        for overrides in [{"wsgi.url_scheme":"http"},{"PATH_INFO":"/admin"},{"QUERY_STRING":"x=1"},{"REQUEST_METHOD":"GET"},{"HTTP_TRANSFER_ENCODING":"chunked"},{"HTTP_CONTENT_ENCODING":"gzip"},{"CONTENT_LENGTH":"003"},{"HTTP_AUTHORIZATION":None}]:
            self.assertEqual(self.api(**overrides),DENIED)
    def test_gateway_migration(self):
        self.assertNotEqual(self.api(),DENIED)
        self.assertNotEqual(self.api(b'{"version":"v1","channel":"api"}'),DENIED)
        self.kernel.stage(self.admin,self.cert)
        self.assertEqual(self.api(b'{"version":"v2","channel":"web"}'),DENIED)
        self.kernel.finalize(self.admin,"v2")
        self.assertEqual(self.kernel.audit(self.admin)["remaining"],16)
    def test_rate_limit(self):
        clock=[1.];rate=RateGate(2,2,lambda:clock[0]);self.assertTrue(rate.take());self.assertTrue(rate.take());self.assertFalse(rate.take())
        clock[0]+=.5;self.assertTrue(rate.take());self.assertFalse(rate.take())
    def test_rate_concurrency(self):
        gate=RateGate(1,10,lambda:1.)
        with ThreadPoolExecutor(max_workers=8) as pool:out=list(pool.map(lambda _:gate.take(),range(100)))
        self.assertEqual(sum(out),10)
    def test_hold_persists(self):
        self.hold.activate()
        self.assertTrue(HoldGate(self.hold_dir).active())
        self.assertEqual(self.api(),DENIED)
    def test_agent_can_hold_only(self):
        sup=Supervisor(self.hold);self.assertIsNone(sup.inspect({"seq":0,"allow":0,"deny":0}))
        self.assertEqual(sup.inspect({"seq":3,"allow":0,"deny":3}),"disclosure_pressure")
        self.assertFalse(self.hold.active())
        self.assertEqual(sup.inspect({"seq":0,"allow":0,"deny":0}),"regression")
        self.assertTrue(self.hold.active());self.assertEqual(self.api(),DENIED)
    def test_malformed_telemetry_holds(self):
        self.assertEqual(Supervisor(self.hold).inspect({"command":"open"}),"telemetry_invalid")
        self.assertTrue(self.hold.active())
    def test_integrity_poll_holds(self):
        with patch.object(self.kernel,"telemetry",side_effect=IntegrityError("test")):
            self.assertEqual(Supervisor(self.hold).poll(self.kernel,self.admin),"integrity_failure")
        self.assertTrue(self.hold.active())
    def test_revocation_after_commit_suppresses(self):
        release=self.kernel.release
        def revoke(*args):
            result=release(*args);self.auth.revoke(self.token);return result
        with patch.object(self.kernel,"release",side_effect=revoke):self.assertEqual(self.api(),DENIED)
        self.assertEqual(self.kernel.audit(self.admin)["remaining"],64)
    def test_manifest_immutable(self):
        xs=[0,1,2,3];ys=[0,0,1,1];m=Manifest("v","asset",xs,[["x",ys]])
        h=m.fingerprint;xs.reverse();ys[0]=100
        self.assertEqual(m.fingerprint,h);self.assertEqual(m.observations("x"),(0,0,1,1))
        with self.assertRaises(TypeError):self.kernel.catalogue["x"]=m
    def test_private_file_read(self):
        p=self.root/"private";p.write_bytes(b"secret");p.chmod(0o600)
        self.assertEqual(private_read(p,6),b"secret")
        with self.assertRaises(ValueError):private_read(p,5)
        p.chmod(0o644)
        with self.assertRaises(ValueError):private_read(p,6)
    def test_private_file_symlink(self):
        p=self.root/"private";p.write_bytes(b"secret");p.chmod(0o600)
        link=self.root/"link";link.symlink_to(p)
        with self.assertRaises(OSError):private_read(link,100)
    def test_same_uid_runtime_rejected(self):
        p=self.root/"config";p.write_text(json.dumps({x:None for x in ["state_dir","hold_dir","session_dir","anchor_socket","anchor_uid","session_key_file","ledger_key_file","asset_manifest","floor","secret_file","rate","burst"]}|{"anchor_uid":os.geteuid()}));p.chmod(0o600)
        with self.assertRaises(ValueError):load_config(p)

class FramingTests(unittest.TestCase):
    class Socket:
        def __init__(self,parts):self.parts=list(parts);self.sent=[];self.t=[]
        def settimeout(self,t):self.t.append(t)
        def recv(self,n):return self.parts.pop(0) if self.parts else b""
        def sendall(self,data):self.sent.append(data)
    def test_multiple_frames(self):
        sock=self.Socket([b'{"one":1}\n{"two":2}\n'])
        stream=DeadlineStream(sock,8)
        self.assertEqual(receive(stream),{"one":1});self.assertEqual(receive(stream),{"two":2})
        send(stream,{"ok":True});self.assertEqual(sock.sent,[b'{"ok":true}\n'])
    def test_expired_deadline(self):
        sock=self.Socket([b'{}\n']);stream=DeadlineStream(sock,8);stream.deadline=0
        with self.assertRaises(TimeoutError):receive(stream)
    def test_duplicate_rejected(self):
        with self.assertRaises(IntegrityError):receive(io.BytesIO(b'{"op":"end","op":"commit","args":[]}\n'))
        with self.assertRaises(ValueError):loads('{"a":1,"a":2}')

if __name__=="__main__":unittest.main()
