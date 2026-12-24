// SPDX-License-Identifier: MIT
//! Standalone QA only: old policy vector frame interface. Not installed.
#[path="lib.rs"] mod pure;
use std::{io::{self,Read,Write},process::ExitCode};
const MAX_BODY:usize=32768;
const MAX_INPUT:usize=32867;
const READ_FRAME:usize=5+1+1+2+1+13+4+MAX_BODY+4+1024*1024+1024;
fn main()->ExitCode{
    if std::env::args().count()!=1{return ExitCode::from(2)}
    let mut input=io::stdin();let mut out=io::stdout();
    let mut magic=[0u8;4];
    if input.read_exact(&mut magic).is_err(){return ExitCode::from(2)}
    if &magic!=b"RMP1"{return ExitCode::from(2)}
    let mut op=[0u8;1];
    if input.read_exact(&mut op).is_err(){return ExitCode::from(2)}
    let mut v=magic.to_vec();v.push(op[0]);
    // Distinct retained small admission frames vs typed row rendering.
    let cap=match op[0]{
        b'H'=>16,
        b'B'|b'P'=>5+4+MAX_BODY,
        b'I'=>5+2+4+MAX_BODY,
        b'F'=>{
            let mut kind=[0u8;1];
            if input.read_exact(&mut kind).is_err(){return ExitCode::from(2)}
            v.push(kind[0]);
            if kind[0]<0x80{MAX_INPUT}else if (0x81..=0x8a).contains(&kind[0]){READ_FRAME}else{return ExitCode::from(2)}
        },
        _=>return ExitCode::from(2)
    };
    if input.take((cap-v.len()+1) as u64).read_to_end(&mut v).is_err()||v.len()>cap{return ExitCode::from(2)}
    let Some(r)=pure::run(&v)else{return ExitCode::from(2)};
    if out.write_all(&r).is_err()||out.flush().is_err(){return ExitCode::from(2)}
    ExitCode::SUCCESS
}
