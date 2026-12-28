// SPDX-License-Identifier: MIT
//! Final2's deliberately small, bounded Markdown preview.
//! User text never supplies a tag, a URL, or an HTML attribute.
use crate::escape;
pub const MAX_SOURCE_BYTES:usize=64*1024;
const MAX_LINES:usize=2048;
const MAX_HTML_CHARS:usize=512*1024;
const MAX_DEPTH:usize=4;

fn ws(ch:char)->bool{ch.is_whitespace()||matches!(ch,'\u{1c}'..='\u{1f}')}
fn word(ch:char)->bool{ch=='_'||ch.is_alphanumeric()}
fn in_limit(s:&str,n:usize)->bool{s.chars().take(n+1).count()<=n}
fn ascii_offset(s:&str,c:u8)->usize{s.as_bytes().iter().take_while(|x|**x==c).count()}
fn leading(s:&str,max:usize)->Option<&str>{
 let n=ascii_offset(s,b' ');(n<=max).then_some(&s[n..])
}
fn hspace(c:char)->bool{matches!(c,' '| '\t')}
fn heading(s:&str)->Option<(usize,&str)>{
 let s=leading(s,3)?;let n=ascii_offset(s,b'#');
 let tail=&s[n..];
 if !(1..=6).contains(&n)||!tail.starts_with(hspace){return None}
 let text=tail.trim_start_matches(hspace);
 Some(((n+2).min(6),if text.is_empty(){&tail[tail.len()-1..]}else{text}))
}
fn quote(s:&str)->Option<&str>{
 let tail=leading(s,3)?.strip_prefix('>')?;
 if tail.starts_with(hspace){Some(&tail[1..])}else{Some(tail)}
}
fn list_item(s:&str)->Option<(usize,&str,&str)>{
 let text=leading(s,24)?;let indent=s.len()-text.len();
 let b=text.as_bytes().first()?;
 let n=if matches!(b,b'-'|b'+'|b'*'){1}else{
   let n=text.bytes().take_while(u8::is_ascii_digit).count();
   if !(1..=9).contains(&n)||!matches!(text.as_bytes().get(n),Some(b'.'|b')')){return None}
   n+1
 };
 let tail=&text[n..];
 if !tail.starts_with(hspace){return None}
 let body=tail.trim_start_matches(hspace);
 if body.is_empty()||body.starts_with(ws){return None}
 Some((indent,&text[..n],body))
}
fn fence(s:&str)->Option<&str>{
 let text=leading(s,3)?;
 let &b=text.as_bytes().first()?;
 if !matches!(b,b'`'|b'~'){return None}
 let n=ascii_offset(text,b);(n>=3).then_some(&text[..n])
}
fn close_fence(s:&str,f:&str)->bool{
 leading(s,3).is_some_and(|s|{
    let s=s.trim_end_matches(hspace);s.len()>=f.len()&&s.bytes().all(|b|b==f.as_bytes()[0])
 })
}
fn rule(s:&str)->bool{
 let Some(text)=leading(s,3)else{return false};
 let Some(&symbol)=text.as_bytes().first()else{return false};
 matches!(symbol,b'-'|b'*'|b'_')&&text.bytes().filter(|x|*x==symbol).count()>=3&&text.bytes().all(|x|x==symbol||matches!(x,b' '|b'\t'))
}
fn reference(s:&str)->bool{
 let Some(text)=leading(s,3).and_then(|s|s.strip_prefix('['))else{return false};
 let Some((id,rem))=text.split_once(']')else{return false};
 !id.is_empty()&&in_limit(id,192)&&rem.strip_prefix(':').is_some_and(|v|v.trim_start_matches(hspace).chars().next().is_some_and(|c|!ws(c)))
}
pub(super) fn starts(s:&str)->bool{s.trim_matches(ws).is_empty()||heading(s).is_some()||quote(s).is_some()||list_item(s).is_some()||
  fence(s).is_some()||rule(s)||reference(s)}
fn bounded_until(s:&str,stop:char,limit:usize,allow_empty:bool)->Option<(usize,&str)>{
 for (cnt,(i,ch)) in s.char_indices().enumerate(){
   if ch==stop{return (cnt<=limit&&(allow_empty||cnt>0)).then_some((i+ch.len_utf8(),&s[..i]))}
   if cnt>=limit{return None}
 }
 None
}
fn code_double(s:&str)->Option<(usize,&str)>{
 let tail=s.strip_prefix("``")?;
 for (cnt,(i,c)) in tail.char_indices().enumerate(){
   if cnt>2048{return None}
   if cnt>0&&c=='`'&&tail[i..].starts_with("``"){return Some((i+4,&tail[..i]))}
 }
 None
}
fn paired<'a>(s:&'a str,prev:Option<char>,delim:&str,symbol:char)->Option<(usize,&'a str)>{
 let tail=s.strip_prefix(delim)?;
 if symbol=='_'&&prev.is_some_and(word){return None}
 let (n,value)=bounded_until(tail,symbol,2048,false)?;
 let end=&tail[n-symbol.len_utf8()..];
 let suffix=end.strip_prefix(delim)?;
 if symbol=='_'&&suffix.chars().next().is_some_and(word){return None}
 Some((n-symbol.len_utf8()+2*delim.len(),value))
}
fn label(s:&str)->Option<(usize,&str)>{
 let pre=if s.starts_with("!["){2}else if s.starts_with('['){1}else{return None};
 let (n,text)=bounded_until(&s[pre..],']',192,true)?;
 let after=&s[pre+n..];
 let (m,_)=if let Some(val)=after.strip_prefix('('){bounded_until(val,')',2048,true)?}
              else{bounded_until(after.strip_prefix('[')?,']',192,true)?};
 Some((pre+n+1+m,text))
}
fn inline(s:&str)->String{
 let mut out=String::new();let mut at=0;let mut prev=None;
 while at<s.len(){
   let tail=&s[at..];
   let first=tail.chars().next().expect("non-empty");
   let pair=match first{
     '\\'=>{
        let next=tail[1..].chars().next();
        next.filter(|ch|matches!(ch,'\\'|'`'|'*'|'_'|'['|']'|'('|')'|'!'|'>'|'#')).map(|_|(2,&tail[1..2],""))
     }
     '`'=>code_double(tail).or_else(||paired(tail,prev,"`",'`')).map(|(n,t)|(n,t,"code")),
     '['|'!'=>label(tail).map(|(n,t)|(n,t,"")),
     '*'=>paired(tail,prev,"**",'*').map(|(n,t)|(n,t,"strong")).or_else(||paired(tail,prev,"*",'*').map(|(n,t)|(n,t,"em"))),
     '_'=>paired(tail,prev,"__", '_').map(|(n,t)|(n,t,"strong")).or_else(||paired(tail,prev,"_", '_').map(|(n,t)|(n,t,"em"))),
     _=>None,
   };
   let n=if let Some((n,text,tag))=pair{
       if !tag.is_empty(){out.push('<');out.push_str(tag);out.push('>')}
       out.push_str(&escape(text));if !tag.is_empty(){out.push_str("</");out.push_str(tag);out.push('>')}
       n
   }else{
       // Fast path copies escaped ordinary spans, not a string allocation per
       // input character.
       let n=tail.char_indices().skip(1).find(|(_,ch)|matches!(ch,'\\'|'`'|'['|'!'|'*'|'_')).map_or(tail.len(),|(i,_)|i);
       out.push_str(&escape(&tail[..n]));n
   };
   prev=tail[..n].chars().next_back();at+=n;
 }
 out
}
pub(super) trait MarkdownRenderer {
    fn inline(&mut self, text: &str) -> Option<String>;

    fn task(&mut self, _text: &str) -> Option<(bool, usize)> {
        None
    }

    fn comments(&self) -> bool {
        false
    }

    fn alert(&self, _marker: &str) -> Option<(&'static str, &'static str)> {
        None
    }

    fn table(&mut self, _lines: &[&str], _begin: usize) -> Result<Option<(String, usize)>, ()> {
        Ok(None)
    }
}

struct Readme;

impl MarkdownRenderer for Readme {
    fn inline(&mut self, text: &str) -> Option<String> {
        Some(inline(text))
    }
}

fn continuation<'a>(lines: &[&'a str], mut i: usize, indent: usize, column: usize) -> (Vec<&'a str>, usize) {
    let mut rows = Vec::new();
    while let Some(&line) = lines.get(i) {
        if line.trim_matches(ws).is_empty() {
            let next = (i + 1..lines.len()).find(|&at| !lines[at].trim_matches(ws).is_empty());
            let Some(next) = next.filter(|&at| ascii_offset(lines[at], b' ') > indent) else {
                break;
            };
            rows.resize(rows.len() + (next - i), "");
            i = next;
            continue;
        }
        let spaces = ascii_offset(line, b' ');
        if spaces <= indent {
            break;
        }
        rows.push(&line[column.min(spaces)..]);
        i += 1;
    }
    (rows, i)
}

fn listing(lines:&[&str],begin:usize,depth:usize,renderer:&mut impl MarkdownRenderer)->Option<(String,usize)>{
 let (indent,marker,_)=list_item(lines[begin]).expect("matched");
 let ordered=marker.as_bytes()[0].is_ascii_digit();
 let tag=if ordered{"ol"}else{"ul"};
 let start=if ordered{marker[..marker.len()-1].parse::<u32>().unwrap_or(1)}else{1};
 let mut out = String::new();
 let mut task_list = false;
 let mut i=begin;
 while let Some((level,mark,text))=lines.get(i).and_then(|line|list_item(line)){
   if level!=indent||mark.as_bytes()[0].is_ascii_digit()!=ordered{break}
   let column = lines[i].len() - text.len();
   if let Some((checked, offset)) = renderer.task(text) {
       task_list = true;
       out.push_str(r#"<li class="task-list-item">"#);
       out.push_str(if checked { r#"<span class="task-checkbox checked">☑</span> "# }
                    else { r#"<span class="task-checkbox">☐</span> "# });
       out.push_str(&renderer.inline(&text[offset..])?);
   } else {
       out.push_str("<li>");
       out.push_str(&renderer.inline(text)?);
   }
   i += 1;
   if renderer.comments() {
       let (nested, next) = continuation(lines, i, indent, column);
       i = next;
       if !nested.is_empty() {
           if depth >= MAX_DEPTH { return None; }
           out.push_str(&blocks(&nested, depth + 1, renderer)?);
       }
       out.push_str("</li>");
       continue;
   }
   while let Some(&line)=lines.get(i){
      if line.trim_matches(ws).is_empty()||ascii_offset(line,b' ')<=indent{break}
      if depth<MAX_DEPTH&&list_item(line).is_some(){
          let (part,next)=listing(lines,i,depth+1,renderer)?;
          out.push_str(&part);i=next;
      }else{
          out.push(' ');out.push_str(&renderer.inline(line.trim_start_matches(' '))?);i+=1;
      }
   }
   out.push_str("</li>");
 }
 let start_attr = if ordered && start != 1 { format!(r#" start="{start}""#) } else { String::new() };
 let task_attr = if task_list { r#" class="task-list""# } else { "" };
 Some((format!("<{tag}{start_attr}{task_attr}>{out}</{tag}>"), i))
}
pub(super) fn code_indent(line: &str) -> usize {
    if line.starts_with("    ") { 4 }
    else if line.starts_with('\t') { 1 }
    else { 0 }
}

fn blocks(lines:&[&str],depth:usize,renderer:&mut impl MarkdownRenderer)->Option<String>{
 let mut out=String::new();let mut i=0;
 while let Some(&line)=lines.get(i){
   if line.trim_matches(ws).is_empty()||reference(line){i+=1;continue}
   if renderer.comments() && code_indent(line) != 0 {
      let mut code = Vec::new();
      while let Some(&row) = lines.get(i).filter(|row| code_indent(row) != 0 || row.trim_matches(ws).is_empty()) {
          code.push(&row[code_indent(row)..]);
          i += 1;
      }
      while code.last().is_some_and(|row| row.trim_matches(ws).is_empty()) { code.pop(); }
      out.push_str(r#"<pre tabindex="0"><code>"#);
      out.push_str(&escape(&code.join("\n")));
      out.push_str("</code></pre>");
      continue;
   }
   if let Some(f)=fence(line){
      let end=(i+1..lines.len()).find(|j|close_fence(lines[*j],f)).unwrap_or(lines.len());
      out.push_str(r#"<pre tabindex="0"><code>"#);out.push_str(&escape(&lines[i+1..end].join("\n")));out.push_str("</code></pre>");
      i=end+1;continue
   }
   if let Some((n,t))=heading(line){
      use std::fmt::Write;let _=write!(out,"<h{n}>{}</h{n}>",renderer.inline(t)?);i+=1;continue
   }
   if rule(line){out.push_str("<hr>");i+=1;continue}
   if quote(line).is_some(){
      let mut quoted=vec![];
      while let Some(q)=lines.get(i).and_then(|r|quote(r)){quoted.push(q);i+=1}
      if depth == 0 {
          if let Some((kind, title)) = renderer.alert(quoted[0])
              .filter(|_| quoted[1..].iter().any(|row| !row.trim_matches(ws).is_empty()))
          {
              use std::fmt::Write;
              let _ = write!(out, r#"<div class="markdown-alert markdown-alert-{kind}"><p class="markdown-alert-title">{}</p>"#, escape(title));
              out.push_str(&blocks(&quoted[1..], depth + 1, renderer)?);
              out.push_str("</div>");
              continue;
          }
      }
      out.push_str("<blockquote>");
      if depth<MAX_DEPTH{out.push_str(&blocks(&quoted,depth+1,renderer)?)}
      else if renderer.comments() { return None; }
      else{out.push_str("<p>");out.push_str(&quoted.iter().map(|r|renderer.inline(r)).collect::<Option<Vec<_>>>()?.join("\n"));out.push_str("</p>")}
      out.push_str("</blockquote>");continue
   }
   if list_item(line).is_some(){let (part,j)=listing(lines,i,depth,renderer)?;out.push_str(&part);i=j;continue}
   if let Some((table, next)) = renderer.table(lines, i).ok()? {
      out.push_str(&table);
      i = next;
      continue;
   }
   out.push_str("<p>");out.push_str(&renderer.inline(line)?);i+=1;
   while let Some(&line)=lines.get(i).filter(|x|!starts(x) && (!renderer.comments() || code_indent(x) == 0)){
      out.push_str(if renderer.comments() { "<br>" } else { "\n" });out.push_str(&renderer.inline(line)?);i+=1;
   }
   out.push_str("</p>");
 }
 Some(out)
}
fn split_lines(text:&str)->Option<Vec<&str>>{
 let mut lines=Vec::new();let mut start=0;
 let mut chars=text.char_indices().peekable();
 while let Some((at,ch))=chars.next(){
   if matches!(ch,'\n'|'\r'|'\u{b}'|'\u{c}'|'\u{1c}'..='\u{1e}'|'\u{85}'|'\u{2028}'|'\u{2029}') {
     lines.push(&text[start..at]);start=at+ch.len_utf8();
     if ch=='\r'&&chars.peek().is_some_and(|(_,ch)|*ch=='\n'){chars.next();start+=1}
     if lines.len()>MAX_LINES{return None}
   }
 }
 if start<text.len(){lines.push(&text[start..]);}
 (lines.len()<=MAX_LINES).then_some(lines)
}
pub fn render(text:&str)->Option<String>{
 render_with(text, &mut Readme)
}

pub(super) fn render_with(text:&str,renderer:&mut impl MarkdownRenderer)->Option<String>{
 if text.len()>MAX_SOURCE_BYTES{return None}
 let html=blocks(&split_lines(text)?,0,renderer)?;
 in_limit(&html,MAX_HTML_CHARS).then_some(html)
}
