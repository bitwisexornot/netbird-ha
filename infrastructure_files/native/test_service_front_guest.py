#!/usr/bin/python3
# test_service_front_guest.py|infrastructure_files/native/test_service_front_guest.py|rev 4.2.0
# Disposable Debian full-system QEMU guest; no outside routes or real keys.
"""Exercise the installed direct TLS front, effective deadline and withdrawal."""
from pathlib import Path
import hashlib
import json
import os
import select
import subprocess
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

HERE=Path(__file__).resolve().parent
BASE=Path("/etc/netbranch-fronts")
STATE=Path("/var/lib/netbranch-fronts")
NS=("nbfront-lab","nbfront-client","nbfront-app")
PROFILE=BASE/"lab.json"
UNIT="netbranch-front@lab.service"
DROP=Path("/etc/systemd/system")/(UNIT+".d")
OWNED=False
PROBE="""
import socket,ssl,sys,time
with socket.create_connection(('100.103.22.2',18443),5) as conn:
    ctx=ssl.create_default_context(cafile=sys.argv[1])
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    with ctx.wrap_socket(conn,server_hostname='portal.example.test') as tls:
        tls.settimeout(0.4)
        tls.sendall(b'ready')
        assert tls.recv(5)==b'ready'
        print('ready',flush=True)
        limit=float(sys.argv[2])
        while time.time()<limit+3:
            try:
                tls.sendall(b'p')
                data=tls.recv(1)
                if data:
                    assert data==b'p'
                    assert time.time() <= limit + 0.5
                    time.sleep(0.1)
                    continue
                print(time.time(),flush=True)
                break
            except socket.timeout:
                # An unacknowledged request cannot be retried on a second
                # connection. The next read will see the deadline closure.
                try:
                    data=tls.recv(1)
                    if data:
                        assert data==b'p'
                        assert time.time() <= limit + 0.5
                        continue
                except socket.timeout:
                    continue
                except (ConnectionResetError,BrokenPipeError,ssl.SSLError):
                    pass
                print(time.time(),flush=True)
                break
            except (ConnectionResetError,BrokenPipeError,ssl.SSLError):
                print(time.time(),flush=True)
                break
        else: raise AssertionError('connection survived deadline')
"""
BACKEND="""
import socket,ssl,sys
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version=ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(sys.argv[1],sys.argv[2])
with socket.socket() as listener:
    listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    listener.bind(('192.168.253.3',18443))
    listener.listen(8)
    while True:
        conn,addr=listener.accept()
        print('accepted',flush=True)
        with conn:
            try:
                with ctx.wrap_socket(conn,server_side=True) as tls:
                    while data:=tls.recv(4096):
                        tls.sendall(data)
            except (ssl.SSLError,OSError): pass
"""
def run(*args,check=True):
    return subprocess.run(args,check=check,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True).stdout

def signed(keys,expiry,generation,previous):
    value=dict(name="lab",service="dashboard",machine=Path("/etc/machine-id").read_text().strip(),
        generation=generation,previous=previous,expires=expiry,overlay="100.103.22.0/24",
        interface="labo",listen="100.103.22.2",port=18443,target=18443,
        path=dict(interface="laba",source="192.168.253.2",destinations=["192.168.253.3"],
             zone="portal.example.test",zones=["netbranch.lab.test"],routes=["100.64.0.0/10","fd00::/8"]))
    body=json.dumps(value,sort_keys=True,separators=(",",":")).encode()
    gid=BASE.stat().st_gid
    for role,key in keys.items():
        for path,content in ((BASE/("allocation-"+role+".der"),key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)),
                            (BASE/("lab.json."+role+".sig"),key.sign(b"netbranch.service-front/"+role.encode()+b"\0"+body))):
            path.write_bytes(content);os.chown(path,0,gid);path.chmod(0o640)
    PROFILE.write_bytes(body);os.chown(PROFILE,0,gid);PROFILE.chmod(0o640)
    result=run("ip","netns","exec",NS[0],"/usr/bin/python3","-IB",
            "/usr/libexec/netbranch/service_front.py","apply","lab")
    digest=hashlib.sha256(body).hexdigest()
    assert result.strip()==digest
    return digest

def start():
    run("systemctl","start",UNIT)
    for i in range(150):
        listing=run("ip","netns","exec",NS[0],"ss","-ltn")
        if any(endpoint in listing for endpoint in ("100.103.22.2:18443","100.103.22.2%labo:18443")):
            return
        time.sleep(0.1)
    raise AssertionError(run("journalctl","-n","20","-u",UNIT,"--no-pager"))

def main():
    global OWNED
    assert os.geteuid()==0 and not BASE.exists() and not STATE.exists() and not DROP.exists()
    assert run("systemd-detect-virt","--vm").strip()=="qemu"
    assert all(not (Path("/run/netns")/name).exists() for name in NS)
    OWNED=True
    run("sh",str(HERE/"install-front.sh"))
    with tempfile.TemporaryDirectory(prefix="nbfront-test-",dir="/run") as work:
        root=Path(work)
        DROP.mkdir(mode=0o755)
        (DROP/"lab.conf").write_text("[Service]\nNetworkNamespacePath=/run/netns/"+NS[0]+"\n")
        run("systemctl","daemon-reload")
        run("openssl","req","-x509","-newkey","ed25519","-nodes","-days","1","-keyout",work+"/key.pem",
            "-out",work+"/cert.pem","-subj","/CN=portal.example.test","-addext","subjectAltName=DNS:portal.example.test")
        (root/"backend.py").write_text(BACKEND)
        (root/"probe.py").write_text(PROBE)
        for ns in NS:
            run("ip","netns","add",ns);run("ip","-n",ns,"link","set","lo","up")
        for front,other,remote,local,foreign in (
            ("labo","labc",NS[1],"100.103.22.2/24","100.103.22.3/24"),
            ("laba","labb",NS[2],"192.168.253.2/24","192.168.253.3/24")):
            run("ip","link","add",front,"type","veth","peer","name",other)
            for name,ns,address in ((front,NS[0],local),(other,remote,foreign)):
                run("ip","link","set",name,"netns",ns)
                run("ip","-n",ns,"addr","add",address,"dev",name)
                run("ip","-n",ns,"link","set",name,"up")
        keys={role:Ed25519PrivateKey.generate() for role in ("network","security")}
        with open(root/"backend.log","w") as log:
            app=subprocess.Popen(["ip","netns","exec",NS[2],"/usr/bin/python3","-IB",work+"/backend.py",
                                  work+"/cert.pem",work+"/key.pem"],stdout=log,stderr=log)
            try:
                end=int(time.time())+35
                previous=signed(keys,end,1,"0"*64)
                start()
                # A malformed prefix cannot establish the destination connection.
                run("ip","netns","exec",NS[1],"/usr/bin/python3","-IB","-c",
                    "import socket\nwith socket.create_connection(('100.103.22.2',18443),3) as s:\n s.sendall(b'plain text'); s.settimeout(2)\n try: assert s.recv(1)==b''\n except ConnectionResetError: pass")
                assert "accepted" not in (root/"backend.log").read_text()
                print("PASS non-TLS prefix never contacted the backend",flush=True)
                result=run("ip","netns","exec",NS[1],"/usr/bin/python3","-IB",work+"/probe.py",
                           work+"/cert.pem",str(end)).splitlines()
                assert result[0]=="ready" and len(result)==2 and float(result[1])<=end+1
                print("PASS installed TLS relay and independent deadline; observed cutoff relative to expiry %.3f s"%
                      (float(result[1])-end),flush=True)
                run("systemctl","stop",UNIT)
                end=int(time.time())+90
                signed(keys,end,2,previous)
                start()
                child=subprocess.Popen(["ip","netns","exec",NS[1],"/usr/bin/python3","-IB",work+"/probe.py",
                                        work+"/cert.pem",str(end)],stdout=subprocess.PIPE,text=True)
                try:
                    assert select.select([child.stdout],[],[],10)[0]
                    assert child.stdout.readline().strip()=="ready"
                    stamp=time.time()
                    PROFILE.unlink()
                    assert select.select([child.stdout],[],[],5)[0]
                    line=child.stdout.readline().strip()
                    assert child.wait(timeout=5)==0 and float(line)-stamp<=4
                    print("PASS revoked signed approval ended established TLS within %.3f s"%
                          (float(line)-stamp),flush=True)
                finally:
                    if child.poll() is None: child.kill();child.wait()
            finally:
                app.terminate()
                app.wait(timeout=5)

if __name__=="__main__":
    try:
        main()
    finally:
        if OWNED:
            run("systemctl","stop",UNIT,check=False)
            if DROP.exists() and (DROP/"lab.conf").exists():
                (DROP/"lab.conf").unlink();DROP.rmdir()
                run("systemctl","daemon-reload")
            for ns in NS:
                run("ip","netns","del",ns,check=False)
