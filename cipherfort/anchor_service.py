"""Privileged-anchor boundary prototype using authenticated local Unix peer credentials.
No network listener. Separate process is supported; test uses same UID.
Anchor filesystem itself must be independently rollback-resistant in production.
"""
from __future__ import annotations
import argparse, json, os, socket, socketserver, stat, struct, threading, time
from cipherfort.strict_json import loads
from contextlib import contextmanager
from pathlib import Path
from cipherfort.anchor import LocalAnchor, AnchoredKernel
from cipherfort.kernel import IntegrityError, encode
MAX_FRAME=2048

def record_ok(record):
    return (isinstance(record,list) and len(record)==2 and type(record[0]) is int and
            0<=record[0]<2**63 and isinstance(record[1],str) and len(record[1])==64
            and all(c in "0123456789abcdef" for c in record[1]))

def receive(stream):
    raw=stream.readline(MAX_FRAME+1)
    if not raw or len(raw)>MAX_FRAME or not raw.endswith(b"\n"):
        raise IntegrityError("invalid anchor frame")
    try: return loads(raw)
    except (ValueError,RecursionError,UnicodeError): raise IntegrityError("invalid anchor frame") from None

def send(stream,value):
    data=encode(value)+b"\n"
    if len(data)>MAX_FRAME: raise IntegrityError("oversize frame")
    stream.write(data);stream.flush()

def dispatch(anchor,req):
    """Validate and execute a single RPC while the caller holds the anchor lock."""
    if (not isinstance(req,dict) or set(req)!={"op","args"}
        or type(req["op"]) is not str or not isinstance(req["args"],list)):
        raise IntegrityError("invalid anchor request")
    op,args=req["op"],req["args"]
    if op=="end" and not args: return True,None
    if op=="bootstrap" and len(args)==1 and record_ok(args[0]) and args[0][0]==0:
        anchor.bootstrap(args[0]);data=None
    elif op=="settle" and len(args)==1 and record_ok(args[0]):
        anchor.settle(args[0]);data=None
    elif op=="prepare" and len(args)==2 and all(record_ok(x) for x in args):
        anchor.prepare(*args);data=None
    elif op=="commit" and len(args)==1 and record_ok(args[0]):
        anchor.commit(args[0]);data=None
    elif op=="exists" and not args: data=os.path.lexists(anchor.path)
    else: raise IntegrityError("invalid anchor action")
    return False,data

class DeadlineStream:
    """Socket framing with an absolute monotonic session deadline (not idle timeout)."""
    def __init__(self,sock,seconds):
        self.sock=sock
        self.deadline=time.monotonic()+seconds
        self.buf=bytearray()
    def _left(self):
        left=self.deadline-time.monotonic()
        if left<=0: raise TimeoutError("anchor deadline")
        self.sock.settimeout(left)
    def readline(self,limit):
        while len(self.buf)<limit:
            at=self.buf.find(b"\n")
            if at>=0:
                data=bytes(self.buf[:at+1]);del self.buf[:at+1];return data
            self._left()
            part=self.sock.recv(min(512,limit-len(self.buf)))
            if not part: break
            self.buf.extend(part)
        data=bytes(self.buf[:limit]);del self.buf[:limit];return data
    def write(self,data):
        self._left();self.sock.sendall(data)
    def flush(self): pass

class AnchorHandler(socketserver.BaseRequestHandler):
    def handle(self):
        stream=DeadlineStream(self.request,8)
        try:
            _,uid,_=struct.unpack("3i",self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
            if uid!=self.server.client_uid: return
            with self.server.anchor.locked():
                send(stream,{"ok":True})
                # A connection serializes one kernel transaction. Bounded command count.
                for _ in range(8):
                    done,data=dispatch(self.server.anchor,receive(stream))
                    if done: return
                    send(stream,{"ok":True,"data":data})
        except (OSError,IntegrityError,TypeError,ValueError,RecursionError):
            try:send(stream,{"ok":False})
            except (OSError,IntegrityError):pass

class AnchorServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads=True
    request_queue_size=8
    def process_request(self,request,client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try: super().process_request(request,client_address)
        except BaseException:
            self._slots.release()
            raise
    def process_request_thread(self,request,client_address):
        try: super().process_request_thread(request,client_address)
        finally: self._slots.release()

    def __init__(self,path,anchor,client_uid,client_gid=None):
        self.anchor=anchor
        self.client_uid=client_uid
        self._slots=threading.BoundedSemaphore(8)
        # Parent is an owner-controlled directory, no silent removal of stale sockets.
        parent=Path(path).parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.geteuid() or parent.st_mode&0o022:
            raise ValueError("unsafe socket directory")
        if os.path.lexists(path): raise FileExistsError("socket exists")
        super().__init__(str(path),AnchorHandler)
        if client_gid is not None: os.chown(path,-1,client_gid)
        os.chmod(path,0o660 if client_gid is not None else 0o600)

class SocketAnchorClient:
    def __init__(self,path,server_uid):
        self.socket_path=str(path)
        self.server_uid=server_uid
        self._tls=threading.local()
    @contextmanager
    def connected_session(self,s):
        """Authenticate and transact over an already connected local socket."""
        if getattr(self._tls,"stream",None) is not None:raise IntegrityError("nested anchor session")
        try:
            _,uid,_=struct.unpack("3i",s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
            if uid!=self.server_uid:raise IntegrityError("unexpected anchor peer")
            stream=DeadlineStream(s,8)
            if receive(stream)!={"ok":True}:raise IntegrityError("anchor denied")
            self._tls.stream=stream
            try:yield
            finally:
                self._tls.stream=None
                try:send(stream,{"op":"end","args":[]})
                except (IntegrityError,OSError):pass
        except OSError:raise IntegrityError("anchor service unavailable") from None
    @contextmanager
    def locked(self):
        try:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
                s.settimeout(8)
                s.connect(self.socket_path)
                with self.connected_session(s):yield
        except OSError:raise IntegrityError("anchor service unavailable") from None
    def _call(self,op,*args):
        stream=getattr(self._tls,"stream",None)
        if stream is None: raise IntegrityError("anchor session required")
        try:
            send(stream,{"op":op,"args":list(args)})
            reply=receive(stream)
            if not isinstance(reply,dict) or reply.get("ok") is not True or set(reply)!={"ok","data"}: raise IntegrityError("anchor rejected")
            return reply["data"]
        except OSError: raise IntegrityError("anchor service unavailable") from None
    def bootstrap(self,record): self._call("bootstrap",record)
    def settle(self,record): self._call("settle",record)
    def prepare(self,before,after): self._call("prepare",before,after)
    def commit(self,after): self._call("commit",after)
    def exists(self): return self._call("exists")

class ServiceAnchoredKernel(AnchoredKernel):
    def __init__(self,*args,anchor_client,**kwargs):
        from cipherfort.kernel import Kernel
        Kernel.__init__(self,*args,**kwargs)
        self.anchor=anchor_client
    def initialize(self,admin,first):
        from cipherfort.kernel import Kernel
        self.auth.check(admin,self.asset,"admin")
        with self.anchor.locked():
            if self.anchor.exists(): raise IntegrityError("anchor already exists")
            Kernel.initialize(self,admin,first)
            c=self._connect()
            try: self.anchor.bootstrap(self._record(c))
            finally: c.close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--socket",required=True)
    p.add_argument("--state-dir",required=True)
    p.add_argument("--key-file",required=True)
    p.add_argument("--identity-file",required=True)
    p.add_argument("--client-uid",type=int,required=True)
    p.add_argument("--client-gid",type=int)
    p.add_argument("--tpm-index",type=lambda x:int(x,0))
    p.add_argument("--tpm-auth-file")
    p.add_argument("--tpm-initial-epoch",type=int)
    p.add_argument("--allow-simulator",action="store_true",
                   help="Explicitly allow local-file anchor for staging only")
    args=p.parse_args()
    # Credentials provisioned separately; never tracked in git.
    def read_private(path,limit):
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0,os.geteuid()) or st.st_mode&0o077:
                raise ValueError("private file required")
            data=f.read(limit+1)
            if len(data)>limit:raise ValueError("file too large")
            return data
    key=read_private(args.key_file,32)
    if len(key)!=32:raise ValueError("32-byte key required")
    identity=loads(read_private(args.identity_file,4096))
    if type(args.client_uid) is not int or args.client_uid<=0 or args.client_uid==os.geteuid():
        raise ValueError("distinct non-root client UID required")
    tpm_options=(args.tpm_index,args.tpm_auth_file,args.tpm_initial_epoch)
    if all(x is not None for x in tpm_options) and not args.allow_simulator:
        from cipherfort.counter_anchor import CounterAnchor,TPMCounter
        anchor=CounterAnchor(args.state_dir,key,identity,
                             TPMCounter(args.tpm_index,args.tpm_auth_file),args.tpm_initial_epoch)
    elif args.allow_simulator and all(x is None for x in tpm_options):
        anchor=LocalAnchor(args.state_dir,key,identity)
    else:raise ValueError("explicit TPM configuration or staging simulator required")
    with AnchorServer(args.socket,anchor,args.client_uid,args.client_gid) as srv:
        srv.serve_forever()
if __name__=="__main__": main()
