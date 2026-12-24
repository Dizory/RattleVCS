// CLI for the native Rust Git kernel packet ABI.
use std::io::{self,Read,Write}; use std::process::ExitCode;
fn main()->io::Result<ExitCode>{
 let mut d=Vec::new(); let mut b=[0u8;8192]; let mut src=io::stdin();let mut dst=io::stdout();
 loop{let n=src.read(&mut b)?;if n==0{break;}let op=if d.is_empty(){b[0]}else{d[0]};let cap=if op==87{rv_kernel::pack_writer::MAX_REQUEST+1}else{rv_kernel::zlib::MAX_ZLIB+1};if d.len()+n>cap{dst.write_all(b"-")?;return Ok(ExitCode::SUCCESS);}d.extend_from_slice(&b[..n]);}
 match rv_kernel::dispatch(&d){Some(v)=>dst.write_all(&v)?,None=>dst.write_all(b"-")?}; Ok(ExitCode::SUCCESS)
}
