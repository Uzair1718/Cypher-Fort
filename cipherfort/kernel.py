"""CipherFort finite-domain reference monitor. Research/staging only."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib, hmac, json, re, sqlite3, time
from pathlib import Path
from collections import Counter
from contextlib import contextmanager
from typing import Iterable
from types import MappingProxyType
from cipherfort.strict_json import loads

def encode(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()
def digest(x): return hashlib.sha256(encode(x)).hexdigest()
def mac(key,x): return hmac.new(key,encode(x),hashlib.sha256).hexdigest()
def valid_id(x): return isinstance(x,str) and bool(re.fullmatch(r"[a-zA-Z0-9_.:-]{1,64}",x))
class Rejected(Exception): pass
class IntegrityError(Exception): pass

@dataclass(frozen=True)
class Manifest:
    version: str
    asset: str
    # Index = internal representation; value = stable canonical hypothesis.
    canonical: tuple[int,...]
    # Each named channel has a fixed observation symbol per internal representation.
    channels: tuple[tuple[str,tuple[int,...]],...]
    def __post_init__(self):
        # Freeze every nested sequence; frozen dataclass alone is shallow.
        if not isinstance(self.canonical,(tuple,list)) or not isinstance(self.channels,(tuple,list)):
            raise ValueError("invalid manifest structure")
        object.__setattr__(self,"canonical",tuple(self.canonical))
        if any(not isinstance(c,(tuple,list)) or len(c)!=2 or not isinstance(c[1],(tuple,list)) for c in self.channels):
            raise ValueError("invalid channel structure")
        object.__setattr__(self,"channels",tuple((name,tuple(values)) for name,values in self.channels))
        n=len(self.canonical)
        if not valid_id(self.version) or not valid_id(self.asset) or not 2<=n<=4096:
            raise ValueError("invalid manifest")
        if any(type(x) is not int for x in self.canonical) or set(self.canonical)!=set(range(n)):
            raise ValueError("non-bijective canonical map")
        names=[name for name,_ in self.channels]
        if any(not valid_id(name) for name in names): raise ValueError("invalid channel name")
        if not names or len(names)>64 or len(set(names))!=len(names):
            raise ValueError("invalid channels")
        for name, table in self.channels:
            if not valid_id(name) or len(table)!=n or any(type(x) is not int or not 0<=x<=65535 for x in table):
                raise ValueError("invalid observation")
    @property
    def fingerprint(self): return digest([self.version,self.asset,self.canonical,self.channels])
    def observations(self,channel):
        for name,table in self.channels:
            if name==channel:
                d=[0]*len(self.canonical)
                for internal,canonical in enumerate(self.canonical):
                    d[canonical]=table[internal]
                return tuple(d)
        raise Rejected("unavailable")

@dataclass(frozen=True)
class Migration:
    old: str
    new: str
    old_hash: str
    new_hash: str
    mapping: tuple[int,...]  # old internal index -> new internal index
    def body(self): return [self.old,self.new,self.old_hash,self.new_hash,self.mapping]

def verify_migration(old:Manifest,new:Manifest,cert:Migration):
    n=len(old.canonical)
    if (old.asset!=new.asset or old.version==new.version or
        len(new.canonical)!=n or cert.old!=old.version or cert.new!=new.version or
        cert.old_hash!=old.fingerprint or cert.new_hash!=new.fingerprint or
        len(cert.mapping)!=n or any(type(i) is not int for i in cert.mapping) or set(cert.mapping)!=set(range(n))):
        raise Rejected("invalid transition")
    if any(old.canonical[i]!=new.canonical[j] for i,j in enumerate(cert.mapping)):
        raise Rejected("invalid correspondence")
    return True

class Authority:
    """Trusted token issuer. Never expose this object/key to a defensive agent."""
    def __init__(self,key):
        if not isinstance(key,bytes) or len(key)<32: raise ValueError("key length")
        self._key=key
    def issue(self,subject,asset,role,ttl=120):
        if not valid_id(subject) or not valid_id(asset) or role not in ("read","admin") or type(ttl) is not int or not 1<=ttl<=300:
            raise ValueError("invalid capability")
        body=[subject,asset,role,int(time.time())+ttl]
        return encode([body,mac(self._key,body)]).decode()
    def check(self,token,asset,role):
        if not isinstance(token,str) or len(token)>1024: raise Rejected("unavailable")
        try:
            body,tag=loads(token)
            subject,a,r,exp=body
            if (not valid_id(subject) or not isinstance(tag,str) or not hmac.compare_digest(tag,mac(self._key,body)) or
                a!=asset or r!=role or type(exp) is not int or exp<=int(time.time()) or exp>int(time.time())+300):
                raise ValueError()
        except (ValueError,TypeError,OverflowError,RecursionError):
            raise Rejected("unavailable") from None

class Kernel:
    """Single asset; global disclosure accounting. All clients share one ledger."""
    def __init__(self,path,manifests:Iterable[Manifest],floor:int,secret:int,state_key:bytes,authority:Authority):
        versions=tuple(manifests)
        if not versions or len(versions)>32: raise ValueError("catalogue size")
        self.catalogue=MappingProxyType({m.version:m for m in versions})
        self.asset=versions[0].asset
        self.n=len(versions[0].canonical)
        if len(self.catalogue)!=len(versions) or any(m.asset!=self.asset or len(m.canonical)!=self.n for m in versions):
            raise ValueError("inconsistent catalogue")
        if type(floor) is not int or not 2<=floor<=self.n or type(secret) is not int or not 0<=secret<self.n:
            raise ValueError("invalid policy")
        if not isinstance(state_key,bytes) or len(state_key)<32: raise ValueError("key length")
        self._key=state_key
        self._secret=secret
        self.floor=floor
        self.auth=authority
        self.path=str(path)
        self.catalogue_hash=digest(sorted((m.version,m.fingerprint) for m in versions))
        self._binding=[self.asset,self.n,self.floor,self.catalogue_hash,self._secret]
    def _connect(self,create=False):
        if create:
            c=sqlite3.connect(self.path,timeout=5,isolation_level=None)
        else:
            c=sqlite3.connect(Path(self.path).resolve().as_uri()+"?mode=rw",uri=True,timeout=5,isolation_level=None)
        c.execute("PRAGMA busy_timeout=5000")
        c.execute("PRAGMA synchronous=FULL")
        c.execute("PRAGMA trusted_schema=OFF")
        return c
    @contextmanager
    def _txn(self):
        c=self._connect()
        try:
            c.execute("BEGIN IMMEDIATE")
            yield c
            c.execute("COMMIT")
        except BaseException:
            if c.in_transaction: c.execute("ROLLBACK")
            raise
        finally: c.close()
    def initialize(self,admin,first):
        self.auth.check(admin,self.asset,"admin")
        if first not in self.catalogue: raise Rejected("unavailable")
        # Exclusive creation: never silently recreate a missing or corrupted database.
        import os
        fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        c=self._connect(create=True)
        try:
            c.execute("BEGIN IMMEDIATE")
            c.execute("CREATE TABLE ledger (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL, tag TEXT NOT NULL)")
            state={"seq":0,"active":[first],"used":[first],"possible":list(range(self.n)),"allow":0,"deny":0}
            self._write(c,state,initial=True)
            c.execute("COMMIT")
        except BaseException:
            if c.in_transaction: c.execute("ROLLBACK")
            raise
        finally: c.close()
    def _read(self,c):
        row=c.execute("SELECT body,tag FROM ledger WHERE id=1").fetchone()
        if row is None: raise IntegrityError("missing ledger")
        try:
            if len(row[0])>100000: raise ValueError()
            st=loads(row[0])
            if not hmac.compare_digest(row[1],mac(self._key,[self._binding,st])): raise ValueError()
            if set(st)!={"seq","active","used","possible","allow","deny"}: raise ValueError()
            for field in ("seq","allow","deny"):
                if type(st[field]) is not int or not 0<=st[field]<2**63: raise ValueError()
            if st["allow"]+st["deny"]>st["seq"]: raise ValueError()
            p=st["possible"]
            if (not isinstance(p,list) or len(p)<self.floor or len(p)>self.n or
                any(type(x) is not int or not 0<=x<self.n for x in p) or p!=sorted(set(p)) or self._secret not in p):
                raise ValueError()
            active,used=st["active"],st["used"]
            if (not isinstance(active,list) or not isinstance(used,list) or
                not 1<=len(active)<=2 or len(set(active))!=len(active) or len(set(used))!=len(used) or
                not set(active)<=set(used)<=set(self.catalogue)):
                raise ValueError()
            return st
        except (ValueError,TypeError,KeyError,RecursionError): raise IntegrityError("ledger verification failed") from None
    def _write(self,c,st,initial=False):
        val=(encode(st).decode(),mac(self._key,[self._binding,st]))
        if initial: c.execute("INSERT INTO ledger VALUES (1,?,?)",val)
        elif c.execute("UPDATE ledger SET body=?,tag=? WHERE id=1",val).rowcount!=1: raise IntegrityError("missing ledger")
    def release(self,token,version,channel):
        """Return only an authorized observation or generic denial (None)."""
        try:
            self.auth.check(token,self.asset,"read")
            if not valid_id(version) or not valid_id(channel): raise Rejected("unavailable")
            with self._txn() as c:
                st=self._read(c)
                if version not in st["active"]: raise Rejected("unavailable")
                obs=self.catalogue[version].observations(channel)
                groups=Counter(obs[h] for h in st["possible"])
                st["seq"]+=1
                if min(groups.values())<self.floor:
                    st["deny"]+=1
                    result=None
                else:
                    # Consult true secret only after a public-partition decision.
                    result=obs[self._secret]
                    st["possible"]=[h for h in st["possible"] if obs[h]==result]
                    st["allow"]+=1
                self._write(c,st)
            return result  # commit occurs before the caller gets the result
        except (Rejected,IntegrityError,sqlite3.Error):
            return None
    def stage(self,admin,certificate):
        self.auth.check(admin,self.asset,"admin")
        if not isinstance(certificate,Migration): raise Rejected("invalid transition")
        with self._txn() as c:
            st=self._read(c)
            if (st["active"]!=[certificate.old] or certificate.new in st["used"] or
                certificate.new not in self.catalogue): raise Rejected("transition unavailable")
            verify_migration(self.catalogue[certificate.old],self.catalogue[certificate.new],certificate)
            # Preserve canonical exposure state; old and new routes share it during overlap.
            st["active"].append(certificate.new)
            st["used"].append(certificate.new)
            st["seq"]+=1
            self._write(c,st)
    def finalize(self,admin,new):
        self.auth.check(admin,self.asset,"admin")
        with self._txn() as c:
            st=self._read(c)
            if len(st["active"])!=2 or st["active"][1]!=new: raise Rejected("transition unavailable")
            st["active"]=[new]
            st["seq"]+=1
            self._write(c,st)
    def telemetry(self,admin):
        self.auth.check(admin,self.asset,"admin")
        with self._txn() as c:
            s=self._read(c)
            return {k:s[k] for k in ("seq","allow","deny")} # no secret, outputs, or feasible set
    def audit(self,admin):
        self.auth.check(admin,self.asset,"admin")
        with self._txn() as c:
            s=self._read(c)
            return {"seq":s["seq"],"active":list(s["active"]),"remaining":len(s["possible"])}
