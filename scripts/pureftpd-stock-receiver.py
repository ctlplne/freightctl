#!/usr/bin/env python3
"""Run the FTPS client's stock receiver profile against stock pure-ftpd.

TestNativeStockReceiver (tag ftpspeer) was written for vsftpd on Linux CI.
This starts the unmodified upstream pure-ftpd 1.0.54 builds from
scripts/install-pureftpd-nonroot.sh (explicit and implicit) as a second,
independent receiver on loopback, with an OpenSSL-made CA and one confined
virtual account each, and runs the same unchanged test. Everything lives in
a private temporary folder that is removed afterwards; the password never
appears in output.
"""
import os, subprocess, secrets, hashlib, json, socket, time, signal, sys, shutil, tempfile
R=os.path.dirname(os.path.dirname(os.path.abspath(__file__))); os.chdir(R)
os.umask(0o077)
S=tempfile.mkdtemp(prefix="freightctl-pureftpd-receiver-")
def run(*a, **k):
    r=subprocess.run(a, cwd=S, capture_output=True, **k)
    if r.returncode: raise SystemExit(f"{a[0]} failed: {r.stderr.decode()[-800:]}")
    return r
def port():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
run("openssl","req","-new","-newkey","rsa:3072","-noenc","-x509","-sha256","-days","1","-subj","/CN=freightctl-stock-recv-CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign","-keyout","ca.key","-out","ca.pem")
run("openssl","req","-new","-newkey","rsa:3072","-noenc","-subj","/CN=127.0.0.1","-keyout","srv.key","-out","srv.csr")
open(S+"/srv.ext","w").write("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
run("openssl","x509","-req","-in","srv.csr","-CA","ca.pem","-CAkey","ca.key","-days","1","-sha256","-extfile","srv.ext","-out","srv.pem")
pw=secrets.token_hex(32); open(S+"/pw","w").write(pw)
ca=open(S+"/ca.pem","rb").read()
procs=[]; cfg={}
try:
  for mode,suffix in (("explicit",""),("implicit","-implicit")):
    d=f"{R}/.cache/freightctl-pureftpd-1.0.54-nonroot{suffix}"
    home=f"{S}/{mode}-home"; os.makedirs(home+"/inbox")
    run(d+"/bin/pure-pw","useradd","freightctl-recv","-u",str(os.getuid()),"-g",str(os.getgid()),"-d",home,"-f",f"{S}/{mode}.passwd","-m","-F",f"{S}/{mode}.pdb",input=(pw+"\n"+pw+"\n").encode())
    p=port(); pas=40000+p%20000
    log=open(f"{S}/{mode}.log","w")
    procs.append(subprocess.Popen([d+"/sbin/pure-ftpd","-S",f"127.0.0.1,{p}","-4","-H","-E","-A","-l",f"puredb:{S}/{mode}.pdb","-Y","3","-2",f"{S}/srv.pem,{S}/srv.key","-p",f"{pas}:{pas+20}","-P","127.0.0.1","-c","8","-C","8","-I","30","-U","077:077"],stdout=log,stderr=log,start_new_session=True))
    for i in range(100):
      try: socket.create_connection(("127.0.0.1",p),0.2).close(); break
      except OSError: time.sleep(0.05)
    cfg[mode]={"address":f"127.0.0.1:{p}","server_name":"127.0.0.1","mode":mode,"user":"freightctl-recv","ca_reference":S+"/ca.pem","ca_sha256":hashlib.sha256(ca).hexdigest(),"password_reference":S+"/pw","password_sha256":hashlib.sha256(pw.encode()).hexdigest()}
  cfg["collection_metadata"]=False
  open(S+"/receiver.json","w").write(json.dumps(cfg))
  env=dict(os.environ, FREIGHTCTL_FTPS_RECEIVER_FILE=S+"/receiver.json")
  r=subprocess.run(["sh","scripts/go.sh","test","-race","-tags","ftpspeer","-count=1","-v","-run","^TestNativeStockReceiver$","./internal/ftpsclient"],env=env,capture_output=True)
  out=r.stdout.decode()+r.stderr.decode()
  print(out[-3000:].replace(pw,"<redacted>"))
  for mode in ("explicit","implicit"):
    leaked = pw in open(f"{S}/{mode}.log").read()
    print(mode, "password in server log:", leaked, "files:", sorted(os.listdir(f"{S}/{mode}-home/inbox")))
    if leaked: sys.exit(1)
  sys.exit(r.returncode)
finally:
  for p in procs:
    os.killpg(p.pid, signal.SIGKILL); p.wait()
  shutil.rmtree(S, ignore_errors=True)
