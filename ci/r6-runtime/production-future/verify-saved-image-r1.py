#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read-only bounded Docker save archive validation; never extract or load."""
import hashlib,json,re,sys,tarfile,zlib
from pathlib import Path,PurePosixPath
MAX_MEMBER=512*1024*1024
MAX_TOTAL=1024*1024*1024
MAX_META=1024*1024
def check(ok,label):
 if not ok:raise AssertionError(label)
def verify(path,image,tag,arch,kind):
 check(re.fullmatch("sha256:[a-f0-9]{64}",image) and arch in ("amd64","arm64") and kind in ("server","release-check"),"expected_identity")
 check(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=MAX_MEMBER,"bounded_archive")
 expected=image.split(":")[1]
 entries={};docs={};names=set();total=expanded_total=0
 with tarfile.open(path,mode="r|gz") as archive:
  for item in archive:
   name=item.name
   pure=PurePosixPath(name)
   check(len(names)<512 and name not in names and len(name)<=240 and not pure.is_absolute() and ".." not in pure.parts,"canonical_unique_member")
   names.add(name)
   if item.isdir():continue
   check(item.isfile() and 0<=item.size<=MAX_MEMBER,"regular_bounded_member")
   total+=item.size;check(total<=MAX_TOTAL,"bounded_total")
   f=archive.extractfile(item);check(f is not None,"regular_member_reader")
   raw=hashlib.sha256();unpacked=hashlib.sha256();n=0;expanded=0
   capture=name=="manifest.json" or expected in pure.name
   if capture:check(item.size<=MAX_META,"bounded_config_metadata")
   data=bytearray() if capture else None
   block=f.read(min(1024*1024,item.size));decoder=zlib.decompressobj(16+zlib.MAX_WBITS) if block.startswith(b"\x1f\x8b") else None
   while block:
    raw.update(block);n+=len(block)
    if data is not None:data.extend(block)
    if decoder is None:
     unpacked.update(block);expanded+=len(block)
    else:
     chunk=block
     while chunk:
      out=decoder.decompress(chunk,1024*1024)
      unpacked.update(out);expanded+=len(out)
      check(expanded<=MAX_MEMBER and not decoder.unused_data,"bounded_layer_gzip")
      chunk=decoder.unconsumed_tail
    check(n<=item.size and expanded<=MAX_MEMBER,"bounded_member_read")
    block=f.read(1024*1024)
   if decoder is not None:check(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,"complete_layer_gzip")
   check(n==item.size,"exact_member_size")
   expanded_total+=expanded;check(expanded_total<=MAX_TOTAL,"bounded_expanded_total")
   entries[name]=(raw.hexdigest(),unpacked.hexdigest())
   if data is not None:docs[name]=json.loads(data)
 manifest=docs.get("manifest.json")
 check(isinstance(manifest,list) and len(manifest)==1,"one_saved_image")
 m=manifest[0]
 check(m.get("RepoTags")==[tag] and isinstance(m.get("Config"),str),"exact_saved_tag")
 cfgname=m["Config"];check(cfgname in entries and entries[cfgname][0]==expected and cfgname in docs,"exact_image_config_hash")
 config=docs[cfgname];settings=config.get("config",{})
 check(config.get("architecture")==arch and config.get("os")=="linux","saved_native_architecture")
 entry=["/usr/local/bin/rv-owner-supervisor"] if kind=="server" else ["/usr/local/bin/rv-release-check"]
 check(settings.get("Entrypoint")==entry and settings.get("User")=="65532:65532" and settings.get("StopSignal")=="SIGTERM" and not settings.get("ExposedPorts") and not settings.get("Volumes"),"saved_runtime_default")
 if kind=="server":check(settings.get("Cmd")==["--operator-launch-full-v2"],"saved_full_default")
 else:check(not settings.get("Cmd"),"saved_sidecar_default")
 layers=m.get("Layers");diffs=config.get("rootfs",{}).get("diff_ids")
 check(isinstance(layers,list) and isinstance(diffs,list) and 1<=len(layers)==len(diffs)<=16 and len(set(layers))==len(layers),"bounded_layer_count")
 for layer,diff in zip(layers,diffs):
  check(layer in entries and diff=="sha256:"+entries[layer][1],"exact_layer_diff_id")
  # Docker containerd store may use OCI content-addressed paths as well.
  name=PurePosixPath(layer)
  if len(name.parts)==3 and name.parts[:2]==("blobs","sha256"):
   check(name.name==entries[layer][0],"exact_oci_blob_address")
 return {"status":"PASS","image":image,"architecture":"linux/"+arch,"kind":kind,"layers":len(layers),"config_and_layer_digests_verified":True}
if __name__=="__main__":
 try:
  check(len(sys.argv)==6,"exact_args")
  print(json.dumps(verify(Path(sys.argv[1]),*sys.argv[2:]),sort_keys=True))
 except (AssertionError,ValueError,OSError,tarfile.TarError,zlib.error,KeyError,TypeError) as e:
  print(json.dumps({"status":"FAIL","class":type(e).__name__,"check":str(e) if isinstance(e,AssertionError) else None},sort_keys=True))
  sys.exit(1)
