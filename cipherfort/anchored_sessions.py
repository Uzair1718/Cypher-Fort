"""Session ledger freshness under a separate trusted anchor.

The anchor and its counter must not be restorable with the application DB.
Whole-ledger validation is intentionally bounded; no silent fallback or reset.
"""
from contextlib import contextmanager
import hmac,os,re,secrets
from cipherfort.kernel import IntegrityError,Rejected,valid_id,mac
from cipherfort.session_authority import SessionAuthority

class AnchoredSessionAuthority(SessionAuthority):
    def __init__(self,*args,anchor,**kwargs):
        super().__init__(*args,**kwargs)
        self.anchor=anchor

    def _record(self,c):
        meta=c.execute("SELECT seq FROM session_meta LIMIT 2").fetchall()
        if len(meta)!=1 or type(meta[0][0]) is not int or not 0<=meta[0][0]<2**63:
            raise IntegrityError("session sequence invalid")
        seq=meta[0][0]
        rows=c.execute("SELECT ident,subject,asset,role,expiry,tag FROM sessions ORDER BY ident LIMIT ?",(self.max_sessions+1,)).fetchall()
        if len(rows)>self.max_sessions:raise IntegrityError("session cap exceeded")
        for ident,subject,asset,role,expiry,tag in rows:
            if (not isinstance(ident,str) or not re.fullmatch(r"[0-9a-f]{64}",ident)
                or not valid_id(subject) or not valid_id(asset) or role not in ("read","admin")
                or type(expiry) is not int or not 0<=expiry<2**63
                or not isinstance(tag,str) or not re.fullmatch(r"[0-9a-f]{64}",tag)
                or not hmac.compare_digest(tag,self._tag(ident,subject,asset,role,expiry))):
                raise IntegrityError("session row invalid")
        return [seq,mac(self._key,["session-ledger-v1",seq,rows])]

    def initialize(self):
        with self.anchor.locked():
            if self.anchor.exists():raise IntegrityError("session anchor already exists")
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            os.close(fd)
            with super()._db() as c:
                c.execute("BEGIN IMMEDIATE")
                c.execute("CREATE TABLE sessions (ident TEXT PRIMARY KEY, subject TEXT NOT NULL, asset TEXT NOT NULL, role TEXT NOT NULL, expiry INTEGER NOT NULL, tag TEXT NOT NULL) WITHOUT ROWID")
                c.execute("CREATE TABLE session_meta (seq INTEGER NOT NULL)")
                c.execute("INSERT INTO session_meta VALUES (0)")
                record=self._record(c)
                c.commit()
            self.anchor.bootstrap(record)

    @contextmanager
    def _txn(self,write=False):
        try:
            with self.anchor.locked(),super()._db() as c:
                c.execute("BEGIN IMMEDIATE")
                before=self._record(c)
                self.anchor.settle(before)
                yield c
                if write:
                    if before[0]>=2**63-1:raise IntegrityError("session sequence exhausted")
                    c.execute("UPDATE session_meta SET seq=?",(before[0]+1,))
                    after=self._record(c)
                    self.anchor.prepare(before,after)
                    c.commit()
                    self.anchor.commit(after)
                else:
                    if self._record(c)!=before:raise IntegrityError("read changed session ledger")
                    c.commit()
        except (IntegrityError,OSError):
            raise Rejected("unavailable") from None

    def issue(self,subject,asset,role,ttl=120):
        if not valid_id(subject) or not valid_id(asset) or role not in ("read","admin") or type(ttl) is not int or not 1<=ttl<=300:
            raise ValueError("invalid capability")
        token=secrets.token_urlsafe(32);ident=self._lookup(token);now=int(self.clock());expiry=now+ttl
        with self._txn(write=True) as c:
            c.execute("DELETE FROM sessions WHERE expiry<=?",(now,))
            if c.execute("SELECT count(*) FROM sessions").fetchone()[0]>=self.max_sessions:raise Rejected("session capacity")
            c.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",(ident,subject,asset,role,expiry,self._tag(ident,subject,asset,role,expiry)))
        return token

    def check(self,token,asset,role):
        ident=self._lookup(token)
        with self._txn() as c:
            row=c.execute("SELECT subject,asset,role,expiry FROM sessions WHERE ident=?",(ident,)).fetchone()
            if row is None:raise Rejected("unavailable")
            _,a,r,expiry=row;now=int(self.clock())
            if a!=asset or r!=role or not now<expiry<=now+300:raise Rejected("unavailable")

    def revoke(self,token):
        ident=self._lookup(token)
        with self._txn(write=True) as c:c.execute("DELETE FROM sessions WHERE ident=?",(ident,))

    def revoke_subject(self,subject,asset):
        if not valid_id(subject) or not valid_id(asset):raise ValueError("invalid scope")
        with self._txn(write=True) as c:c.execute("DELETE FROM sessions WHERE subject=? AND asset=?",(subject,asset))
