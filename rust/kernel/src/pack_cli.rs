use rv_kernel::pack_reader as pack;
use std::io::{self,Write,Read};
use std::env;
use std::fs::File;
use std::process::ExitCode;

fn nibble(x: u8) -> Option<u8> {
    if x >= 48 && x <= 57 { Some(x-48) }
    else if x >= 97 && x <= 102 { Some(x-87) }
    else { None }
}

fn from_hex(text: &[u8]) -> Option<[u8;20]> {
    if text.len() != 40 { return None; }
    let mut out = [0u8;20];
    let mut i = 0;
    while i < 20 {
        out[i] = (nibble(text[i*2])? << 4) | nibble(text[i*2+1])?;
        i += 1;
    }
    Some(out)
}

fn run() -> Option<(u8,Vec<u8>)> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 { return None; }

    let mut idx = Vec::new();
    let mut pack = Vec::new();
    File::open(&args[2]).ok()?.take((pack::MAX_IDX+1) as u64).read_to_end(&mut idx).ok()?;
    File::open(&args[3]).ok()?.take((pack::MAX_PACK+1) as u64).read_to_end(&mut pack).ok()?;
    if args[1]=="--list" {return Some((0,pack::names(&idx,&pack)?));}
    let name=from_hex(args[1].as_bytes())?;
    pack::read(&idx,&pack,&name)
}

fn main() -> io::Result<ExitCode> {
    let mut out = io::stdout();
    match run() {
        Some((kind,data)) => {
            out.write_all(&[43,kind])?;
            out.write_all(&data)?;
        }
        None => out.write_all(b"-")?,
    }
    Ok(ExitCode::SUCCESS)
}
