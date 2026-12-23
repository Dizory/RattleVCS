# SPDX-License-Identifier: MIT
"""Offline reproducibility check for the separately licensed UCD 15 range projection."""
from argparse import ArgumentParser
from itertools import groupby
from pathlib import Path
import unicodedata

p=ArgumentParser(description=__doc__)
mode=p.add_mutually_exclusive_group(required=True)
mode.add_argument("--check",action="store_true")
mode.add_argument("--output",type=Path,help="new output file, never overwrite the reviewed source")
args=p.parse_args()
if unicodedata.unidata_version!="15.0.0":raise SystemExit("Use a Python Unicode 15.0.0 standard library.")
def visible(cp):
    return cp==32 or unicodedata.category(chr(cp))[0] not in "CZ"
count=0
ranges=[]
for bit,values in groupby(range(0x110000),visible):
    group=list(values)
    if any(chr(cp).isprintable()!=bit for cp in group):
        raise ValueError("reference printable projection differs")
    count+=len(group)
    if bit:ranges.append((group[0],group[-1]))
header="// Derived compact projection of Unicode 15.0 general categories; not the original UCD.\n// Derived data copyright (c) 2022 Unicode, Inc. Unicode License V3: notices/Unicode-data.txt.\n"
tail="pub fn ok(c:char)->bool{let n=c as u32;let mut lo=0usize;let mut hi=RANGES.len();while lo<hi{let i=(lo+hi)/2;let (a,b)=RANGES[i];if n<a{hi=i}else if n>b{lo=i+1}else{return true}}false}\n"
output=(header+"const RANGES:&[(u32,u32)]=&[\n"+"".join(f"({a},{b}),\n" for a,b in ranges)+"];\n"+tail).encode("ascii")
if args.check:
    if (Path(__file__).resolve().parent/"native"/"printable.rs").read_bytes()!=output:
        raise SystemExit("The frozen projection differs from Unicode 15.0.0 stdlib.")
    print(f"Unicode 15.0: {len(ranges)} exact ranges, all {count} code-point positions match.")
else:
    with args.output.open("xb") as f:f.write(output)
