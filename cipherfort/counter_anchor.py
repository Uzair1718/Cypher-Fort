"""Fail-closed anchor freshness bound to independently protected monotonic state.
The hardware adapter requires separate TPM provisioning and validation.
No software counter is a production trust root.
"""
from __future__ import annotations
import hmac,os,re,stat,subprocess
from pathlib import Path
from cipherfort.anchor import LocalAnchor
from cipherfort.kernel import IntegrityError,mac
from cipherfort.strict_json import loads

_MAX_EPOCH=2**64-1

def record_ok(r):
    return (isinstance(r,list) and len(r)==2 and type(r[0]) is int
        and 0<=r[0]<2**63 and isinstance(r[1],str)
        and re.fullmatch(r"[0-9a-f]{64}",r[1]) is not None)

def valid_state(s):
    return (isinstance(s,dict) and set(s)=={"current","pending"}
        and record_ok(s["current"]) and (s["pending"] is None
        or (record_ok(s["pending"]) and s["pending"][0]==s["current"][0]+1)))

class CounterAnchor(LocalAnchor):
    """Every authenticated anchor mutation consumes one fresh hardware epoch.

    Crash after counter increment but before durable write deliberately halts.
    No automatic reconciliation or reuse of counter epochs is permitted.
    """
    def __init__(self,directory,key,identity,counter,initial_epoch):
        super().__init__(directory,key,["counter-anchor-v1",identity,initial_epoch])
        if type(initial_epoch) is not int or not 0<=initial_epoch<_MAX_EPOCH:
            raise ValueError("invalid provisioned epoch")
        self.counter=counter;self.initial_epoch=initial_epoch
    def _epoch(self):
        try:epoch=self.counter.read()
        except Exception:raise IntegrityError("independent counter unavailable") from None
        if type(epoch) is not int or not 0<=epoch<=_MAX_EPOCH:
            raise IntegrityError("invalid independent counter")
        return epoch
    def _envelope(self):
        try:
            fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,"rb") as f:
                st=os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise ValueError()
                raw=f.read(8193)
            if len(raw)>8192:raise ValueError()
            envelope,tag=loads(raw)
            if not isinstance(envelope,dict) or set(envelope)!={"epoch","state"}:raise ValueError()
            if not isinstance(tag,str) or not re.fullmatch(r"[0-9a-f]{64}",tag):raise ValueError()
            if not hmac.compare_digest(tag,mac(self.key,[self.identity,envelope])):raise ValueError()
            epoch=envelope["epoch"]
            if type(epoch) is not int or not self.initial_epoch<epoch<=_MAX_EPOCH or not valid_state(envelope["state"]):raise ValueError()
            if epoch!=self._epoch():raise ValueError()
            return envelope
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            raise IntegrityError("counter-bound anchor verification failed") from None
    def read(self):return self._envelope()["state"]
    def bootstrap(self,record):
        if not record_ok(record) or record[0]!=0:raise IntegrityError("invalid bootstrap")
        if os.path.lexists(self.path) or self._epoch()!=self.initial_epoch:
            raise IntegrityError("counter anchor already initialized or diverged")
        self.write({"current":record,"pending":None})
    def write(self,payload):
        if not valid_state(payload):raise IntegrityError("invalid counter anchor state")
        if os.path.lexists(self.path):expected=self._envelope()["epoch"]
        else:
            if payload["current"][0]!=0 or payload["pending"] is not None:raise IntegrityError("no initialized anchor")
            expected=self.initial_epoch
        if expected>=_MAX_EPOCH or self._epoch()!=expected:raise IntegrityError("counter epoch mismatch")
        try:actual=self.counter.advance(expected)
        except Exception:raise IntegrityError("counter advance failed") from None
        if type(actual) is not int or actual!=expected+1 or self._epoch()!=actual:
            raise IntegrityError("counter advance not confirmed")
        # Durable write uses existing authenticated temp+fsync+atomic replace implementation.
        # Never reuse actual epoch on any write/verification failure.
        super().write({"epoch":actual,"state":payload})
        if self._envelope()!={"epoch":actual,"state":payload}:raise IntegrityError("counter commit verification failed")

class TPMCounter:
    """Adapter for an already provisioned dedicated TPM 2.0 NV counter index.
    No create/delete/reset operations, no network, no shell, no secret argv.
    Exact physical device, counter index and provisioning epoch must be trusted.
    """
    def __init__(self,index,auth_file):
        if type(index) is not int or not 0x01000000<=index<=0x01ffffff:
            raise ValueError("invalid NV index")
        p=Path(auth_file)
        if not p.is_absolute():raise ValueError("absolute authorization file")
        st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077 or st.st_size>1024:
            raise ValueError("private TPM auth file required")
        self.index=f"0x{index:08x}";self.auth=str(p)
        if not Path("/dev/tpmrm0").exists():raise IntegrityError("physical TPM device unavailable")
        for name in ("tpm2_nvread","tpm2_nvincrement"):
            if not os.access("/usr/bin/"+name,os.X_OK):raise IntegrityError("TPM tooling unavailable")
    def _run(self,name,args):
        common=["-T","device:/dev/tpmrm0","-C",self.index,"-P","file:"+self.auth]
        try:
            return subprocess.run(["/usr/bin/"+name,*common,*args,self.index],check=True,
                  stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,env={"PATH":"/usr/bin:/bin","LANG":"C"}).stdout
        except (OSError,subprocess.SubprocessError):raise IntegrityError("TPM command failed") from None
    def read(self):
        raw=self._run("tpm2_nvread",["-s","8","-o","/dev/stdout"])
        if len(raw)!=8:raise IntegrityError("invalid TPM counter response")
        return int.from_bytes(raw,"big")
    def advance(self,expected):
        if self.read()!=expected:raise IntegrityError("TPM counter changed")
        self._run("tpm2_nvincrement",[])
        value=self.read()
        if value!=expected+1:raise IntegrityError("unexpected TPM advancement")
        return value
