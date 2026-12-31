"""Production-oriented WSGI boundary. A trusted TLS terminator is required.
No public admin routes; fixed-size denials; admission limit is per process.
"""
import os,re,stat,threading,time
from pathlib import Path
from cipherfort.strict_json import loads
from cipherfort.gateway import response
from cipherfort.kernel import valid_id,Rejected,IntegrityError
from cipherfort.agents import Snapshot,Swarm
import sqlite3

class RateGate:
    def __init__(self,rate=10,burst=20,clock=time.monotonic):
        if type(rate) is not int or type(burst) is not int or not 1<=rate<=1000 or not 1<=burst<=1000:
            raise ValueError("invalid admission limits")
        self.rate=rate;self.burst=burst;self.clock=clock
        self._credit=float(burst);self._last=clock();self._lock=threading.Lock()
    def take(self):
        with self._lock:
            now=self.clock()
            self._credit=min(self.burst,self._credit+max(0,now-self._last)*self.rate)
            self._last=max(now,self._last)
            if self._credit<1:return False
            self._credit-=1;return True

class HoldGate:
    """Persistent deny latch. No remote or agent API for clearing it."""
    def __init__(self,directory):
        self.directory=Path(directory)
        st=self.directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:
            raise ValueError("private hold directory required")
        self.path=self.directory/"QUARANTINE"
        self._latched=threading.Event()
    def active(self):
        if self._latched.is_set():return True
        try:self.path.lstat();return True
        except FileNotFoundError:return False
        except OSError:return True
    def activate(self):
        self._latched.set()
        try:fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        except FileExistsError:return
        try:
            os.write(fd,b"security hold\n");os.fsync(fd)
        finally:os.close(fd)
        d=os.open(self.directory,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(d)
        finally:os.close(d)

class Supervisor:
    """Only trusted telemetry reaches this deterministic advisory agent.
    Its sole automated side effect is a restrictive hold on integrity anomalies.
    Ordinary disclosure-pressure advisories never trigger global quarantine.
    """
    def __init__(self,hold):
        self.hold=hold;self.swarm=Swarm();self._lock=threading.Lock()
    def inspect(self,telemetry):
        with self._lock:
            if not isinstance(telemetry,dict) or set(telemetry)!={"seq","allow","deny"}:
                event="telemetry_invalid"
            else:event=self.swarm.tick(Snapshot(**telemetry))
            if event in ("telemetry_invalid","regression"):self.hold.activate()
            return event
    def poll(self,kernel,admin):
        try:return self.inspect(kernel.telemetry(admin))
        except (IntegrityError,Rejected,sqlite3.Error):
            self.hold.activate();return "integrity_failure"

class HardenedGateway:
    def __init__(self,kernel,hold,rate=None):
        self.kernel=kernel;self.hold=hold;self.rate=rate or RateGate()
    def __call__(self,environ,start_response):
        value=None
        try:
            if self.rate.take() and not self.hold.active():
                value=self._observe(environ)
        except (ValueError,TypeError,KeyError,RecursionError,UnicodeError,OSError,Rejected,IntegrityError,sqlite3.Error):
            value=None
        body=response(value)
        start_response("200 OK",[
          ("Content-Type","application/json"),("Content-Length",str(len(body))),
          ("Cache-Control","no-store, private"),("Pragma","no-cache"),
          ("X-Content-Type-Options","nosniff"),("X-Frame-Options","DENY"),
          ("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'"),
          ("Referrer-Policy","no-referrer"),("Strict-Transport-Security","max-age=31536000")])
        return [body]
    def _observe(self,e):
        # WSGI scheme must come from the authenticated, controlled transport.
        if (e.get("wsgi.url_scheme")!="https" or e.get("REQUEST_METHOD")!="POST"
            or e.get("PATH_INFO")!="/observe" or e.get("QUERY_STRING","")
            or e.get("CONTENT_TYPE")!="application/json"
            or e.get("HTTP_CONTENT_ENCODING") or e.get("HTTP_TRANSFER_ENCODING")):return None
        header=e.get("HTTP_AUTHORIZATION","")
        if not isinstance(header,str) or not re.fullmatch(r"Bearer [A-Za-z0-9_-]{43}",header):return None
        ln=e.get("CONTENT_LENGTH","")
        if not isinstance(ln,str) or not re.fullmatch(r"[1-9][0-9]{0,2}",ln) or int(ln)>512:return None
        raw=e["wsgi.input"].read(int(ln))
        if not isinstance(raw,bytes) or len(raw)!=int(ln):return None
        req=loads(raw)
        if not isinstance(req,dict) or set(req)!={"version","channel"} or not all(valid_id(x) for x in req.values()):return None
        token=header[7:]
        value=self.kernel.release(token,req["version"],req["channel"])
        if value is not None:
            # Recheck revocation / hold before returning; consumed state stays consumed.
            self.kernel.auth.check(token,self.kernel.asset,"read")
            if self.hold.active():return None
        return value
