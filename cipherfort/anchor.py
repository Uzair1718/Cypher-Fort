"""Trusted local anchor simulator: transactional pending/committed protocol.
Deploying anchor and ledger in one trust domain does NOT defeat joint rollback.
Linux/POSIX only; all callers must use the same lock in the trusted directory.
"""
from __future__ import annotations
from contextlib import contextmanager
import os, stat, fcntl, tempfile, hmac, json, time
from pathlib import Path
from cipherfort.kernel import Kernel, IntegrityError, encode, mac

class LocalAnchor:
    def __init__(self,directory,key,identity):
        if not isinstance(key,bytes) or len(key)<32: raise ValueError("anchor key length")
        self.dir=Path(directory)
        self.key=key
        self.identity=identity
        st=self.dir.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode & 0o077:
            raise ValueError("anchor directory must be private and owned by service")
        self.path=self.dir/"anchor.json"
    @contextmanager
    def locked(self):
        fd=None
        try:
            fd=os.open(self.dir/"anchor.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077: raise IntegrityError("invalid anchor lock")
            deadline=time.monotonic()+5
            while True:
                try:
                    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic()>=deadline: raise IntegrityError("anchor lock deadline")
                    time.sleep(0.01)
            yield
        except OSError:
            raise IntegrityError("anchor unavailable") from None
        finally:
            if fd is not None: os.close(fd)
    def read(self):
        try:
            fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,"rb") as f:
                st=os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077: raise ValueError()
                raw=f.read(8193)
            if len(raw)>8192: raise ValueError()
            payload,tag=json.loads(raw)
            if not hmac.compare_digest(tag,mac(self.key,[self.identity,payload])): raise ValueError()
            if set(payload)!={"current","pending"}: raise ValueError()
            for x in (payload["current"],payload["pending"]):
                if x is None: continue
                if not isinstance(x,list) or len(x)!=2 or type(x[0]) is not int or x[0]<0 or not isinstance(x[1],str) or len(x[1])!=64: raise ValueError()
            if payload["current"] is None or (payload["pending"] and payload["pending"][0]!=payload["current"][0]+1): raise ValueError()
            return payload
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            raise IntegrityError("anchor verification failed") from None
    def write(self,payload):
        tmp=None
        try:
            fd,tmp=tempfile.mkstemp(prefix=".anchor-",dir=self.dir)
            with os.fdopen(fd,"wb") as f:
                f.write(encode([payload,mac(self.key,[self.identity,payload])]))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp,self.path)
            tmp=None
            fd=os.open(self.dir,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try: os.fsync(fd)
            finally: os.close(fd)
        except OSError:
            raise IntegrityError("anchor update failed") from None
        finally:
            if tmp:
                try: os.unlink(tmp)
                except OSError: pass
    def exists(self): return os.path.lexists(self.path)
    def bootstrap(self,record):
        if os.path.lexists(self.path): raise IntegrityError("anchor already exists")
        self.write({"current":record,"pending":None})
    def settle(self,record):
        a=self.read()
        if a["pending"] is None:
            if record!=a["current"]: raise IntegrityError("ledger rollback or divergence")
        elif record==a["pending"]:
            # Commit reached storage but result was not returned until anchor finalized.
            self.write({"current":record,"pending":None})
        elif record==a["current"]:
            # Database transaction rolled back; no output was released while pending.
            self.write({"current":record,"pending":None})
        else: raise IntegrityError("unknown pending ledger")
    def prepare(self,before,after):
        a=self.read()
        if a!={"current":before,"pending":None} or after[0]!=before[0]+1:
            raise IntegrityError("nonmonotonic transaction")
        self.write({"current":before,"pending":after})
    def commit(self,after):
        a=self.read()
        if a["pending"]!=after: raise IntegrityError("unknown anchor commit")
        self.write({"current":after,"pending":None})

class AnchoredKernel(Kernel):
    def __init__(self,*args,anchor_directory,anchor_key,**kwargs):
        super().__init__(*args,**kwargs)
        self.anchor=LocalAnchor(anchor_directory,anchor_key,[self.asset,self.catalogue_hash,self.floor,self.n])
    def _record(self,c):
        st=self._read(c)
        tag=c.execute("SELECT tag FROM ledger WHERE id=1").fetchone()[0]
        return [st["seq"],tag]
    def initialize(self,admin,first):
        self.auth.check(admin,self.asset,"admin")
        with self.anchor.locked():
            if os.path.lexists(self.anchor.path): raise IntegrityError("anchor already exists")
            super().initialize(admin,first)
            c=self._connect()
            try: self.anchor.bootstrap(self._record(c))
            finally: c.close()
    @contextmanager
    def _txn(self):
        with self.anchor.locked():
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                before=self._record(c)
                self.anchor.settle(before)
                yield c
                after=self._record(c)
                if after!=before: self.anchor.prepare(before,after)
                c.execute("COMMIT")
                if after!=before: self.anchor.commit(after)
                # callers can only return observations after this point
            except BaseException:
                if c.in_transaction: c.execute("ROLLBACK")
                raise
            finally: c.close()
