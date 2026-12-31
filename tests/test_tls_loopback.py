"""Actual localhost HTTPS validation using temporary synthetic credentials.
The WSGI server is test-only; never serve it publicly.
"""
import http.client,io,json,os,ssl,socket,subprocess,tempfile,threading,unittest
from pathlib import Path
from secrets import token_bytes
from wsgiref.simple_server import make_server,WSGIRequestHandler
from cipherfort.kernel import Authority
from cipherfort.anchor import AnchoredKernel
from examples.demo import fixture
from cipherfort.gateway import DENIED
from cipherfort.hardened_gateway import HardenedGateway,HoldGate,RateGate
from cipherfort.session_authority import SessionAuthority

class TLSRequestHandler(WSGIRequestHandler):
    def get_environ(self):
        environ=super().get_environ()
        # Derived from this actual TLS socket, never an inbound forwarding header.
        if isinstance(self.connection,ssl.SSLSocket):environ["HTTPS"]="on"
        return environ
    def log_message(self,*args):pass

class LiveTLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.certs=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.certs.cleanup)
        p=Path(cls.certs.name);cls.cert=p/"cert.pem";cls.key=p/"key.pem"
        try:
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost","-keyout",str(cls.key),"-out",str(cls.cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        except (OSError,subprocess.SubprocessError) as e:raise unittest.SkipTest("OpenSSL test fixture unavailable") from e
        cls.server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server_context.minimum_version=ssl.TLSVersion.TLSv1_2
        cls.server_context.load_cert_chain(cls.cert,cls.key)
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name);a,b,self.m=fixture();self.asset=a.asset
        ad=root/"anchor";ad.mkdir(mode=0o700)
        hd=root/"hold";hd.mkdir(mode=0o700);self.hold=HoldGate(hd)
        self.auth=SessionAuthority(root/"sessions.db",token_bytes(32));self.auth.initialize()
        self.admin=self.auth.issue("admin",self.asset,"admin")
        self.user=self.auth.issue("client",self.asset,"read")
        self.k=AnchoredKernel(root/"ledger",(a,b),16,173,token_bytes(32),self.auth,anchor_directory=ad,anchor_key=token_bytes(32))
        self.k.initialize(self.admin,"v1")
        app=HardenedGateway(self.k,self.hold,RateGate(100,100))
        try:self.server=make_server("127.0.0.1",0,app,handler_class=TLSRequestHandler)
        except PermissionError:self.skipTest("loopback listener unavailable")
        self.addCleanup(self.server.server_close)
        self.server.socket=self.server_context.wrap_socket(self.server.socket,server_side=True)
        self.port=self.server.server_port
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs={"poll_interval":.05},daemon=True);self.thread.start()
        self.addCleanup(self.stop)
        self.context=ssl.create_default_context(cafile=str(self.cert))
        self.context.minimum_version=ssl.TLSVersion.TLSv1_2
    def stop(self):self.server.shutdown();self.thread.join(3)
    def request(self,payload=b'{"version":"v1","channel":"web"}',token=None,method="POST",path="/observe",extra=None,context=None,host="localhost"):
        con=http.client.HTTPSConnection(host,self.port,context=context or self.context,timeout=3)
        try:
            hdr={"Authorization":"Bearer "+(self.user if token is None else token),"Content-Type":"application/json"}
            hdr.update(extra or {})
            con.request(method,path,payload,hdr)
            r=con.getresponse();data=r.read();return r.status,dict((k.lower(),v) for k,v in r.getheaders()),data
        finally:con.close()
    def test_tls_verified_certificate_and_observation(self):
        status,headers,data=self.request()
        self.assertEqual(status,200);self.assertNotEqual(data,DENIED)
        self.assertEqual(len(data),len(DENIED));self.assertIn("no-store",headers["cache-control"])
        self.assertEqual(headers["x-content-type-options"],"nosniff")
    def test_tls_untrusted_certificate(self):
        with self.assertRaises(ssl.SSLCertVerificationError):self.request(context=ssl.create_default_context())
    def test_tls_wrong_hostname(self):
        with self.assertRaises(ssl.SSLCertVerificationError):self.request(host="127.0.0.1")
    def test_no_plaintext_http(self):
        con=http.client.HTTPConnection("127.0.0.1",self.port,timeout=2)
        try:
            con.request("GET","/observe")
            with self.assertRaises((OSError,http.client.HTTPException)):con.getresponse()
        finally:con.close()
    def test_tls_malformed_and_admin_rejected(self):
        for kwargs in ({"payload":b'{"version":"v1","version":"v2","channel":"web"}'},
                       {"path":"/admin"},{"token":self.admin},{"extra":{"Content-Encoding":"gzip"}},
                       {"method":"GET"},{"token":"x"*43}):
            self.assertEqual(self.request(**kwargs)[2],DENIED)
        self.assertEqual(self.k.audit(self.admin)["remaining"],256)
    def test_tls_revocation_and_hold(self):
        self.assertNotEqual(self.request()[2],DENIED)
        self.auth.revoke(self.user);self.assertEqual(self.request()[2],DENIED)
        self.user=self.auth.issue("client",self.asset,"read");self.hold.activate()
        self.assertEqual(self.request()[2],DENIED)
    def test_tls_cross_version_migration(self):
        self.assertNotEqual(self.request()[2],DENIED)
        self.assertNotEqual(self.request(b'{"version":"v1","channel":"api"}')[2],DENIED)
        self.k.stage(self.admin,self.m)
        self.assertEqual(self.request(b'{"version":"v2","channel":"web"}')[2],DENIED)
        self.k.finalize(self.admin,"v2")
        self.assertEqual(self.k.audit(self.admin)["remaining"],16)
    def test_tls_protocol_negotiation(self):
        with socket.create_connection(("127.0.0.1",self.port),timeout=2) as raw:
            with self.context.wrap_socket(raw,server_hostname="localhost") as conn:
                self.assertIn(conn.version(),("TLSv1.2","TLSv1.3"))
                conn.sendall(b"GET /observe HTTP/1.0\r\nHost: localhost\r\n\r\n")
                while conn.recv(4096):pass
    def test_tls_forged_forwarding_header_not_needed(self):
        # HTTPS is based on transport; user-supplied proto cannot downgrade it.
        self.assertNotEqual(self.request(extra={"X-Forwarded-Proto":"http"})[2],DENIED)
