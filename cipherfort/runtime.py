"""Explicitly provisioned, single-asset deployment candidate.
No embedded HTTP server, default secrets, remote management or automatic reset.
"""
import argparse,os,stat
from pathlib import Path
from cipherfort.strict_json import loads
from cipherfort.kernel import Manifest,Migration,Rejected
from cipherfort.anchored_sessions import AnchoredSessionAuthority
from cipherfort.anchor_service import SocketAnchorClient,ServiceAnchoredKernel
from cipherfort.hardened_gateway import HardenedGateway,HoldGate,RateGate,Supervisor

def private_read(path,limit):
    if not isinstance(path,(str,Path)) or not Path(path).is_absolute():
        raise ValueError("absolute path required")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0,os.geteuid()) or st.st_mode&0o077:
            raise ValueError("private owned regular file required")
        data=f.read(limit+1)
        if len(data)>limit:raise ValueError("file too large")
        return data

def private_dir(path):
    if not isinstance(path,str) or not Path(path).is_absolute():raise ValueError("absolute directory required")
    st=Path(path).lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise ValueError("private directory required")
    return Path(path)

def load_config(path):
    c=loads(private_read(path,2_000_000))
    keys={"state_dir","hold_dir","session_dir","anchor_socket","anchor_uid","session_anchor_socket","session_anchor_uid","session_key_file","ledger_key_file","asset_manifest","floor","secret_file","rate","burst"}
    if not isinstance(c,dict) or set(c)!=keys:raise ValueError("invalid config")
    if type(c["anchor_uid"]) is not int or c["anchor_uid"]<=0 or c["anchor_uid"]==os.geteuid():raise ValueError("distinct non-root anchor UID required")
    if not isinstance(c["anchor_socket"],str) or not Path(c["anchor_socket"]).is_absolute():raise ValueError("absolute socket required")
    if type(c["session_anchor_uid"]) is not int or c["session_anchor_uid"]<=0 or c["session_anchor_uid"]==os.geteuid():raise ValueError("distinct non-root session anchor UID required")
    if not isinstance(c["session_anchor_socket"],str) or not Path(c["session_anchor_socket"]).is_absolute():raise ValueError("absolute session socket required")
    if Path(c["session_anchor_socket"]).resolve()==Path(c["anchor_socket"]).resolve():raise ValueError("separate session anchor required")
    state,hold,sessions=[private_dir(c[k]) for k in ("state_dir","hold_dir","session_dir")]
    if len({state.resolve(),hold.resolve(),sessions.resolve()})!=3:raise ValueError("distinct directories required")
    catalog=loads(private_read(c["asset_manifest"],2_000_000))
    if not isinstance(catalog,list) or not 1<=len(catalog)<=32:raise ValueError("invalid catalogue")
    manifests=tuple(Manifest(**m) for m in catalog)
    ledger_key=private_read(c["ledger_key_file"],32)
    session_key=private_read(c["session_key_file"],32)
    if len(ledger_key)!=32 or len(session_key)!=32 or ledger_key==session_key:raise ValueError("distinct 32-byte keys required")
    secret=loads(private_read(c["secret_file"],128))
    auth=AnchoredSessionAuthority(sessions/"sessions.db",session_key,anchor=SocketAnchorClient(c["session_anchor_socket"],c["session_anchor_uid"]))
    client=SocketAnchorClient(c["anchor_socket"],c["anchor_uid"])
    kernel=ServiceAnchoredKernel(state/"ledger.db",manifests,c["floor"],secret,ledger_key,auth,anchor_client=client)
    return kernel,auth,HoldGate(hold),RateGate(c["rate"],c["burst"])

def application_factory():
    config=os.environ.get("CIPHERFORT_CONFIG")
    if not config:raise RuntimeError("CIPHERFORT_CONFIG required")
    kernel,auth,hold,rate=load_config(config)
    # Never bootstrap in a serving process.
    if not Path(kernel.path).is_file() or not auth.path.is_file():raise RuntimeError("explicit provisioning required")
    return HardenedGateway(kernel,hold,rate)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True)
    sub=p.add_subparsers(dest="action",required=True)
    sub.add_parser("init-sessions")
    i=sub.add_parser("issue");i.add_argument("subject");i.add_argument("role",choices=["read","admin"]);i.add_argument("--ttl",type=int,default=120)
    sub.add_parser("revoke");r=sub.add_parser("revoke-subject");r.add_argument("subject")
    l=sub.add_parser("init-ledger");l.add_argument("version")
    m=sub.add_parser("stage");m.add_argument("certificate")
    f=sub.add_parser("finalize");f.add_argument("version")
    sub.add_parser("audit");sub.add_parser("monitor")
    args=p.parse_args()
    k,a,h,_=load_config(args.config)
    if args.action=="init-sessions":a.initialize()
    elif args.action=="issue":print(a.issue(args.subject,k.asset,args.role,args.ttl))
    elif args.action=="revoke":
        import getpass
        a.revoke(getpass.getpass("Token: "))
    elif args.action=="revoke-subject":a.revoke_subject(args.subject,k.asset)
    else:
        import getpass
        token=getpass.getpass("Admin token: ")
        if args.action=="init-ledger":k.initialize(token,args.version)
        elif args.action=="stage":
            c=loads(private_read(args.certificate,100000));c["mapping"]=tuple(c["mapping"]);k.stage(token,Migration(**c))
        elif args.action=="finalize":k.finalize(token,args.version)
        elif args.action=="audit":print(k.audit(token))
        elif args.action=="monitor":print(Supervisor(h).poll(k,token))
if __name__=="__main__":main()
