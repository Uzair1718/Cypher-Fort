"""Small abstract protocol model checker, independent of filesystem implementation.
Explores crash boundaries and ledger-only rollback for 3 successful increments.
The anchor is assumed trusted and not rolled back; no real hardware proof.
"""
from collections import deque
def verify(limit=3):
    # tuple of (phase, DB sequence, committed anchor, pending sequence, last released)
    start=("idle",0,0,None,0)
    seen={start};todo=deque([start]);edges=0
    while todo:
        phase,db,committed,pending,released=state=todo.popleft()
        assert released<=committed or phase=="halted",state
        nxt=[]
        if phase=="idle":
            if db!=committed: nxt.append(("halted",db,committed,pending,released))
            elif db<limit: nxt.append(("prepared",db,committed,db+1,released))
        elif phase=="prepared":
            # crash before database commit: discard unfinished transaction
            nxt.extend([("idle",db,committed,None,released),("db_committed",pending,committed,pending,released)])
        elif phase=="db_committed":
            # after DB commit but before final anchor, no result may be released
            if db==pending: nxt.append(("finalized",db,pending,None,released))
            elif db==committed: nxt.append(("idle",db,committed,None,released))
            else: nxt.append(("halted",db,committed,pending,released))
        elif phase=="finalized":
            if db==committed:
                # either crash before response or release.
                nxt.extend([("idle",db,committed,None,released),("idle",db,committed,None,db)])
            else:nxt.append(("halted",db,committed,None,released))
        if phase!="halted":
            for old in range(db):
                # Replacing only ledger state; the anchor remains intact.
                if phase=="prepared": continue # SQLite transaction not committed yet
                nxt.append((phase,old,committed,pending,released))
        for s in nxt:
            edges+=1
            if s not in seen: seen.add(s);todo.append(s)
    print(f"Abstract states: {len(seen)}, transitions: {edges}; invariant held.")
    return len(seen),edges
if __name__=="__main__":verify()
