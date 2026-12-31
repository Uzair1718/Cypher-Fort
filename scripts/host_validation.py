"""Isolated Linux runner acceptance test. Root solely for dropping subprocess
credentials to two unused numeric UIDs; synthetic fixtures, temporary dirs,
no account creation, no external networking, no persistent service installation.
Run ONLY on an authorized disposable Linux test host.
"""
import io,json,os,pwd,grp,shutil,socket,sqlite3,stat,subprocess,sys,tempfile,time
from pathlib import Path
from dataclasses import asdict
from secrets import token_bytes

def child(config):
    from cipherfort.runtime import load_config,application_factory
    from cipherfort.gateway import DENIED
    k,a,h,_=load_config(config)
    a.initialize();admin=a.issue("test-admin",k.asset,"admin");token=a.issue("test-client",k.asset,"read")
    k.initialize(admin,"v1")
    os.environ["CIPHERFORT_CONFIG"]=config
    app=application_factory()
    def call(v,ch):
        raw=json.dumps({"version":v,"channel":ch}).encode()
        env={"wsgi.url_scheme":"https","REQUEST_METHOD":"POST","PATH_INFO":"/observe","QUERY_STRING":"","CONTENT_TYPE":"application/json","CONTENT_LENGTH":str(len(raw)),"HTTP_AUTHORIZATION":"Bearer "+token,"wsgi.input":io.BytesIO(raw)}
        return b"".join(app(env,lambda *_:None))
    assert call("v1","web")!=DENIED and call("v1","api")!=DENIED
    from examples.demo import fixture
    k.stage(admin,fixture()[2]);assert call("v2","web")==DENIED
    k.finalize(admin,"v2");assert k.audit(admin)["remaining"]==16
    snap=a.path.parent/"pre-revocation.db"
    with sqlite3.connect(a.path) as src,sqlite3.connect(snap) as dst:src.backup(dst)
    a.revoke(token);assert call("v2","api")==DENIED
    shutil.copyfile(snap,a.path);assert call("v2","api")==DENIED
    from cipherfort.kernel import Rejected
    try:a.check(admin,k.asset,"admin")
    except Rejected:pass
    else:raise AssertionError("restored session database accepted")
    h.activate();assert h.active()
    print("Distinct UID runtime, migration, revocation, session rollback rejection and hold acceptance passed")

def host():
    if not sys.platform.startswith("linux") or os.geteuid()!=0:
        raise SystemExit("Disposable Linux root runner required")
    app_uid,anchor_uid,shared_gid=45001,45002,45003
    for uid in (app_uid,anchor_uid):
        try:pwd.getpwuid(uid)
        except KeyError:pass
        else:raise SystemExit("Test UID already assigned; use a disposable runner")
    try:grp.getgrgid(shared_gid)
    except KeyError:pass
    else:raise SystemExit("Test GID already assigned; use a disposable runner")
    from examples.demo import fixture
    with tempfile.TemporaryDirectory(prefix="cipherfort-host-") as tmp:
        root=Path(tmp);root.chmod(0o755)
        code=root/"code";code.mkdir(mode=0o755)
        project=Path(__file__).resolve().parents[1]
        for folder in ("cipherfort","examples"):
            shutil.copytree(project/folder,code/folder,ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
            (code/folder).chmod(0o755)
            for p in (code/folder).glob("*.py"):p.chmod(0o644)
        shutil.copyfile(__file__,code/"host_validation.py");(code/"host_validation.py").chmod(0o644)
        def directory(name,uid,mode=0o700):
            d=root/name;d.mkdir(mode=mode);os.chown(d,uid,shared_gid);return d
        anchor_dir=directory("anchor",anchor_uid);sock_dir=directory("socket",anchor_uid,0o750)
        session_anchor_dir=directory("session-anchor",anchor_uid);session_sock_dir=directory("session-socket",anchor_uid,0o750)
        app_dir=directory("app",app_uid);state=directory("state",app_uid);hold=directory("hold",app_uid);sessions=directory("sessions",app_uid)
        def write(p,data,uid):
            p.write_bytes(data);os.chown(p,uid,shared_gid);p.chmod(0o600);return str(p)
        a,b,_=fixture();identity=write(anchor_dir/"identity.json",b'["host-acceptance-only"]',anchor_uid)
        anchor_key=write(anchor_dir/"anchor.key",token_bytes(32),anchor_uid)
        session_identity=write(session_anchor_dir/"identity.json",b'["host-session-acceptance-only"]',anchor_uid)
        session_anchor_key=write(session_anchor_dir/"anchor.key",token_bytes(32),anchor_uid)
        manifest=write(app_dir/"manifest.json",json.dumps([asdict(a),asdict(b)]).encode(),app_uid)
        ledger_key=write(app_dir/"ledger.key",token_bytes(32),app_uid)
        session_key=write(app_dir/"session.key",token_bytes(32),app_uid)
        secret=write(app_dir/"secret.json",b"173",app_uid)
        sock=str(sock_dir/"anchor.sock")
        session_sock=str(session_sock_dir/"anchor.sock")
        cfg=write(app_dir/"config.json",json.dumps({"state_dir":str(state),"hold_dir":str(hold),"session_dir":str(sessions),"anchor_socket":sock,"anchor_uid":anchor_uid,"session_anchor_socket":session_sock,"session_anchor_uid":anchor_uid,"session_key_file":session_key,"ledger_key_file":ledger_key,"asset_manifest":manifest,"floor":16,"secret_file":secret,"rate":100,"burst":100}).encode(),app_uid)
        procs=[]
        try:
            for path,folder,key,ident in ((sock,anchor_dir,anchor_key,identity),(session_sock,session_anchor_dir,session_anchor_key,session_identity)):
                proc=subprocess.Popen([sys.executable,"-m","cipherfort.anchor_service","--socket",path,"--state-dir",str(folder),"--key-file",key,"--identity-file",ident,"--client-uid",str(app_uid),"--client-gid",str(shared_gid),"--allow-simulator"],user=anchor_uid,group=shared_gid,extra_groups=[],cwd=code,env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1"})
                procs.append(proc)
                for _ in range(100):
                    if proc.poll() is not None:raise RuntimeError("anchor service exited")
                    if Path(path).exists() and stat.S_IMODE(Path(path).stat().st_mode)==0o660:break
                    time.sleep(.05)
                else:raise RuntimeError("anchor readiness timeout")
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as peer:
                    peer.settimeout(3);peer.connect(path);assert peer.recv(2048)==b""
            subprocess.run([sys.executable,str(code/"host_validation.py"),"--child",cfg],user=app_uid,group=shared_gid,extra_groups=[],cwd=code,env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1"},timeout=30,check=True)
        finally:
            for proc in procs:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
    print("Host validation passed using two distinct non-root subprocess UIDs")
if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--child":child(sys.argv[2])
    elif len(sys.argv)==1:host()
    else:raise SystemExit("invalid arguments")
