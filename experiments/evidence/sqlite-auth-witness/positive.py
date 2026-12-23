# SPDX-License-Identifier: MIT
"""Positive only: corrected real writer API preserves active SQLite writer lock."""
import argparse,hashlib,json,os,re,secrets,selectors,sqlite3,subprocess,sys,tempfile,tomllib
from pathlib import Path
from shutil import copyfile

PIN="65f482d771632f6efa2e2bfb79f5c60a9606a72eb35369a70585f066ddb16a5b"
def run(a):
    base=a.base.resolve(strict=True)
    assert hashlib.sha256((base/"forge_auth.py").read_bytes()).hexdigest()=="18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283"
    sys.path.insert(0,str(base));from forge_auth import Store
    results=[]
    for raw in a.writers:
        writer=raw.resolve(strict=True)
        current=writer/"src/lib.rs";text=current.read_text()
        assert "AuthWitness::open" in text and "struct Anchor{path:PathBuf,dir:File,file:File}" not in text
        marker=re.search(r'#\[path="([^"]+)"\]\s*mod auth_witness;',text)
        helper=(current.parent/(marker.group(1) if marker else "auth_witness.rs")).resolve(strict=True)
        assert hashlib.sha256(helper.read_bytes()).hexdigest()==PIN
        pkg=tomllib.loads((writer/"Cargo.toml").read_text())["package"]["name"]
        with tempfile.TemporaryDirectory(prefix="rv-sqlite-positive-") as stage:
            root=Path(stage);src=root/"src";src.mkdir(mode=0o700)
            copyfile(Path(__file__).with_name("probe.rs"),src/"main.rs")
            (root/"Cargo.toml").write_text('[package]\nname="rv-positive-fence-example"\nversion="0.1.0"\nedition="2021"\n'
                f'[dependencies]\nreviewed = {{ path = {json.dumps(str(writer))}, package = {json.dumps(pkg)} }}\n')
            env=dict(os.environ)
            cmd=["cargo","build","--release","--offline","--manifest-path",str(root/"Cargo.toml")]
            if a.arm:
                assert a.arm_sysroot
                cmd+=["--target","aarch64-unknown-linux-gnu"]
                env.pop("RV_SQLITE_LIB",None);env.pop("RV_OPENSSL_CRYPTO_LIB",None)
            built=subprocess.run(cmd,env=env,timeout=90,capture_output=True)
            if built.returncode!=0:raise RuntimeError(built.stderr.decode("utf-8","replace"))
            if a.arm:
                probe=root/"target/aarch64-unknown-linux-gnu/release/rv-positive-fence-example"
                argv=[str(a.arm.resolve(strict=True)),str((a.arm_sysroot/"lib/ld-linux-aarch64.so.1").resolve(strict=True)),
                      "--library-path",str((a.arm_sysroot/"usr/lib/aarch64-linux-gnu").resolve(strict=True)),str(probe)]
            else:
                argv=[str(root/"target/release/rv-positive-fence-example")]
            store=Store(root/"auth")
            store.bootstrap("owner",secrets.token_urlsafe(30))
            store.register_repo("push-demo")
            _,pat=store.issue_pat("owner","push-demo","write",1,"synthetic public API lock fixture")
            parts=(b"push-demo",b"owner",pat.encode())
            auth=b"RVACL1\0"+bytes(map(len,parts))+b"".join(parts)
            conf={"RV_WRITE_POLICY":str(a.policy.resolve(strict=True))}
            if a.qemu:conf["RV_WRITE_POLICY_QEMU"]=str(a.qemu.resolve(strict=True))
            p=subprocess.Popen([*argv,str(store.path)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=conf)
            try:
                p.stdin.write(auth);p.stdin.flush()
                with selectors.DefaultSelector() as sel:
                    sel.register(p.stdout,selectors.EVENT_READ)
                    assert sel.select(15)
                label=p.stdout.readline()
                if label!=b"HELD after two real per-request permits\n":
                    if p.poll() is None:p.kill()
                    _,err=p.communicate(timeout=8)
                    raise AssertionError((label,err))
                with sqlite3.connect(store.path,timeout=.12,isolation_level=None) as contender:
                    try:contender.execute("BEGIN IMMEDIATE")
                    except sqlite3.OperationalError as e:assert e.sqlite_errorcode==sqlite3.SQLITE_BUSY
                    else:raise AssertionError("independent writer entered while actual publication intent was held")
                out,err=p.communicate(b"G",timeout=12)
                assert p.returncode==0 and out==b"RELEASED\n" and not err
                with sqlite3.connect(store.path,timeout=.12,isolation_level=None) as contender:
                    contender.execute("BEGIN IMMEDIATE")
                    contender.execute("ROLLBACK")
            finally:
                if p.poll() is None:p.kill();p.wait()
            results.append({"writer":pkg,"public_authorized_operations":2,"sqlite_busy_before_commit":True,"sqlite_write_after_commit":True})
    print(json.dumps({"fixture_only":True,"helpers_sha256":PIN,"cases":results}))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("base",type=Path)
    p.add_argument("policy",type=Path)
    p.add_argument("writers",type=Path,nargs="+")
    p.add_argument("--qemu",type=Path)
    p.add_argument("--arm",type=Path)
    p.add_argument("--arm-sysroot",type=Path)
    run(p.parse_args())
