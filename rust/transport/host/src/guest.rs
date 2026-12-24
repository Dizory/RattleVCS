use rv_native_reusable_packed_branches::core;
use std::{io,time::Instant};
pub struct Guest;
impl Guest{pub fn call(&self,cmd:&[u8],raw:&[u8],limit:usize,stop:Instant)->io::Result<Vec<u8>>{core::Core::open()?.call(cmd,raw,limit,stop)}}
