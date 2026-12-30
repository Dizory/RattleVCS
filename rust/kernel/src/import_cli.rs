use rv_kernel::pack_reader as pack;
use std::io::{self,Write,Read};
use std::process::ExitCode;

fn main() -> io::Result<ExitCode> {
    let src = io::stdin();
    let mut out = io::stdout();
    let mut data = Vec::new();
    src.take((pack::MAX_PACK+1) as u64).read_to_end(&mut data)?;
    match pack::index_packet(&data) {
        Some(idx) => {
            out.write_all(b"+")?;
            out.write_all(&idx)?;
        }
        None => out.write_all(b"-")?,
    }
    Ok(ExitCode::SUCCESS)
}
