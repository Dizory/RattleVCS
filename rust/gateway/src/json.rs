// SPDX-License-Identifier: MIT
//! Strict bounded request reader, plus response JSON string escaping.
pub enum Field { Text(String), Int(i64), Null, Object(Params), Array(Vec<Field>), Bool(bool), Decimal(String) }
pub type Params=Vec<(String,Field)>;

struct Parser<'a>{raw:&'a[u8],pos:usize,nodes:usize,node_limit:usize}

impl Parser<'_>{
 fn peek(&self)->Option<u8>{self.raw.get(self.pos).copied()}
 fn bump(&mut self)->Option<u8>{let b=self.peek()?;self.pos+=1;Some(b)}
 fn space(&mut self){while matches!(self.peek(),Some(b' '|b'\n'|b'\r'|b'\t')){self.pos+=1;}}
 fn take(&mut self,byte:u8)->bool{
  if self.peek()==Some(byte){self.pos+=1;true}else{false}
 }
 fn expect(&mut self,byte:u8)->Option<()>{self.take(byte).then_some(())}
 fn literal(&mut self,s:&[u8])->Option<()>{
  if !self.raw[self.pos..].starts_with(s){return None} self.pos+=s.len();Some(())
 }
 fn quad(&mut self)->Option<u32>{
  let mut val=0;
  for _ in 0..4{
   let c=self.bump()?;
   let b=match c{b'0'..=b'9'=>c-b'0',b'a'..=b'f'=>c-b'a'+10,b'A'..=b'F'=>c-b'A'+10,_=>return None};
   val=val*16+b as u32;
  }
  Some(val)
 }
 fn string(&mut self)->Option<String>{
  self.expect(b'"')?;
  let mut data=Vec::new();
  loop {
   match self.bump()?{
    b'"'=>return String::from_utf8(data).ok(),
    b'\\'=>match self.bump()?{
     c @ (b'"'|b'\\'|b'/')=>data.push(c),
     b'b'=>data.push(8),
     b'f'=>data.push(12),
     b'n'=>data.push(10),
     b'r'=>data.push(13),
     b't'=>data.push(9),
     b'u'=>{
      let first=self.quad()?;
      let scalar=if (0xd800..=0xdbff).contains(&first){
       self.literal(b"\\u")?;
       let second=self.quad()?;
       if !(0xdc00..=0xdfff).contains(&second){return None}
       0x10000+(first-0xd800)*1024+(second-0xdc00)
      }else{first};
      let ch=char::from_u32(scalar)?;
      let mut buf=[0u8;4];
      data.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
     }
     _=>return None,
    },
    c if c>=32=>data.push(c),
    _=>return None,
   }
  }
 }
 fn digits(&mut self)->usize{
  let start=self.pos;
  while matches!(self.peek(),Some(b'0'..=b'9')){self.pos+=1;}
  self.pos-start
 }
 fn number(&mut self)->Option<()>{
  let start=self.pos;self.take(b'-');
  if !self.take(b'0') && self.digits()==0{return None}
  let mut frac=false;
  if self.take(b'.'){frac=true;if self.digits()==0{return None}}
  if self.take(b'e')||self.take(b'E'){
   frac=true;
   if !self.take(b'+'){self.take(b'-');}
   if self.digits()==0{return None}
  }
  let s=std::str::from_utf8(&self.raw[start..self.pos]).ok()?;
  if frac {
   s.parse::<f64>().ok()?.is_finite().then_some(())
  }else{
   let n=s.parse::<i64>().ok()?;
   (-9007199254740991..=9007199254740991).contains(&n).then_some(())
  }
 }
 fn tick(&mut self,depth:usize)->Option<()>{
  self.nodes+=1;
  (depth<=16&&self.nodes<=self.node_limit).then_some(())
 }
 fn object(&mut self,depth:usize)->Option<Params>{
  self.tick(depth)?;
  self.expect(b'{')?;self.space();
  let mut data:Params=Vec::new();
  if self.take(b'}'){return Some(data)}
  loop{
   self.tick(depth+1)?;
   let key=self.string()?;
   if data.iter().any(|(seen,_)|*seen==key){return None}
   self.space();self.expect(b':')?;self.space();
   let value=self.value(depth+1)?;
   data.push((key,value));
   self.space();
   if self.take(b'}'){return Some(data)}
   self.expect(b',')?;self.space();
  }
 }
 fn value(&mut self,depth:usize)->Option<Field>{
  match self.peek()?{
   b'{'=>Some(Field::Object(self.object(depth)?)),
   b'['=>{
    self.tick(depth)?;self.bump()?;self.space();
    let mut entries=Vec::new();
    if self.take(b']'){return Some(Field::Array(entries))}
    loop {
     entries.push(self.value(depth+1)?);self.space();
     if self.take(b']'){return Some(Field::Array(entries))}
     self.expect(b',')?;self.space();
    }
   }
   b'"'=>{self.tick(depth)?;Some(Field::Text(self.string()?))}
   b't'=>{self.tick(depth)?;self.literal(b"true")?;Some(Field::Bool(true))}
   b'f'=>{self.tick(depth)?;self.literal(b"false")?;Some(Field::Bool(false))}
   b'n'=>{self.tick(depth)?;self.literal(b"null")?;Some(Field::Null)}
   _=>{self.tick(depth)?;let pos=self.pos;self.number()?;let n=std::str::from_utf8(&self.raw[pos..self.pos]).ok()?.parse::<i64>();Some(match n{Ok(v)=>Field::Int(v),Err(_)=>Field::Decimal(std::str::from_utf8(&self.raw[pos..self.pos]).ok()?.to_owned())})}
  }
 }
}
pub fn params(bytes:&[u8])->Option<Params>{
 object(bytes,32768,2048)
}
pub fn response(bytes:&[u8])->Option<Params>{
 object(bytes,super::MAX_REPLY,32768)
}
fn object(bytes:&[u8],limit:usize,node_limit:usize)->Option<Params>{
 if bytes.len()>limit{return None}
 std::str::from_utf8(bytes).ok()?;
 let mut p=Parser{raw:bytes,pos:0,nodes:0,node_limit};
 p.space();let obj=p.object(0)?;p.space();
 (p.pos==bytes.len()).then_some(obj)
}

pub fn escape(out:&mut String,value:&str){
 out.push('"');
 for ch in value.chars(){
  match ch{
   '"'=>out.push_str("\\\""),
   '\\'=>out.push_str("\\\\"),
   '\n'=>out.push_str("\\n"),
   '\r'=>out.push_str("\\r"),
   '\t'=>out.push_str("\\t"),
   _ if ch as u32 <=31=>{
    let c=ch as usize;let h=b"0123456789abcdef";
    out.push_str("\\u00");out.push(h[c/16] as char);out.push(h[c%16] as char);
   },
   _=>out.push(ch),
  }
 }
 out.push('"');
}
