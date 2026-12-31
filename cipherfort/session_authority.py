"""Opaque short-lived capabilities, explicit provisioning and revocation.
Single trusted issuer and private local database; revocation DB rollback is not
protected by the observation anchor. Tokens expire in <=300 seconds.
"""
from contextlib import contextmanager
import hashlib,hmac,os,re,secrets,sqlite3,stat,time
from pathlib import Path
from cipherfort.kernel import Rejected,valid_id,mac

class SessionAuthority:
    def __init__(self,path,key,clock=time.time,max_sessions=10000):
        if not isinstance(key,bytes) or len(key)!=32: raise ValueError("32-byte key required")
        if type(max_sessions) is not int or not 1<=max_sessions<=100000: raise ValueError("session cap")
        self.path=Path(path);self._key=key;self.clock=clock;self.max_sessions=max_sessions
        st=self.path.parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:
            raise ValueError("private owned directory required")
    def _lookup(self,token):
        if type(token) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{43}",token):
            raise Rejected("unavailable")
        return hmac.new(self._key,b"session-id:"+token.encode("ascii"),hashlib.sha256).hexdigest()
    def _tag(self,ident,subject,asset,role,expiry):
        return mac(self._key,["session-v1",ident,subject,asset,role,expiry])
    @contextmanager
    def _db(self):
        try:
            st=self.path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:
                raise Rejected("unavailable")
            c=sqlite3.connect(self.path.absolute().as_uri()+"?mode=rw",uri=True,timeout=2)
            try:
                c.execute("PRAGMA trusted_schema=OFF")
                c.execute("PRAGMA synchronous=FULL")
                with c:yield c
            finally:c.close()
        except (sqlite3.Error,OSError): raise Rejected("unavailable") from None
    def initialize(self):
        fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        os.close(fd)
        with self._db() as c:
            c.execute("CREATE TABLE sessions (ident TEXT PRIMARY KEY, subject TEXT NOT NULL, asset TEXT NOT NULL, role TEXT NOT NULL, expiry INTEGER NOT NULL, tag TEXT NOT NULL) WITHOUT ROWID")
    def issue(self,subject,asset,role,ttl=120):
        if not valid_id(subject) or not valid_id(asset) or role not in ("read","admin") or type(ttl) is not int or not 1<=ttl<=300:
            raise ValueError("invalid capability")
        token=secrets.token_urlsafe(32);ident=self._lookup(token);now=int(self.clock());expiry=now+ttl
        with self._db() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("DELETE FROM sessions WHERE expiry<=?",(now,))
            if c.execute("SELECT count(*) FROM sessions").fetchone()[0]>=self.max_sessions: raise Rejected("session capacity")
            c.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",(ident,subject,asset,role,expiry,self._tag(ident,subject,asset,role,expiry)))
        return token
    def check(self,token,asset,role):
        ident=self._lookup(token)
        with self._db() as c:
            row=c.execute("SELECT subject,asset,role,expiry,tag FROM sessions WHERE ident=?",(ident,)).fetchone()
        if row is None: raise Rejected("unavailable")
        subject,a,r,expiry,tag=row;now=int(self.clock())
        if (not valid_id(subject) or a!=asset or r!=role or type(expiry) is not int
            or not now<expiry<=now+300 or not isinstance(tag,str) or not re.fullmatch(r"[0-9a-f]{64}",tag) or not hmac.compare_digest(tag,self._tag(ident,subject,a,r,expiry))):
            raise Rejected("unavailable")
    def revoke(self,token):
        ident=self._lookup(token)
        with self._db() as c: c.execute("DELETE FROM sessions WHERE ident=?",(ident,))
    def revoke_subject(self,subject,asset):
        if not valid_id(subject) or not valid_id(asset): raise ValueError("invalid scope")
        with self._db() as c: c.execute("DELETE FROM sessions WHERE subject=? AND asset=?",(subject,asset))
