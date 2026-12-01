//! SAPPHON-342: compare local SAPPHON-341 history against a separately pinned digest.
//! Never grants quorum, custody, admission, winner or recovery.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let h=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?.to_string();
 if !hex(&h){return Err("SHA_FORMAT_HOLD".into())}Ok(h)
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_OR_SIZE_HOLD".into())}
 let mut b=vec![];File::open(p).map_err(|_|"OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"READ_HOLD")?;
 if b.len() as u64>cap{return Err("READ_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{s.split('|').find_map(|x|x.strip_prefix(&format!("{k}=")))}
struct History{freeze:String,heads:Vec<String>}
fn history(raw:&[u8])->Result<History,String>{
 let t=std::str::from_utf8(raw).map_err(|_|"REGISTRY_UTF8_HOLD")?;
 if !t.ends_with('\n'){return Err("REGISTRY_TRUNCATED_HOLD".into())}
 let mut lines=t.lines();let hdr=lines.next().ok_or("REGISTRY_EMPTY_HOLD")?;
 let freeze=field(hdr,"freeze_sha256").ok_or("FREEZE_MISSING_HOLD")?.to_string();
 if !hex(&freeze) || hdr!=format!("SAPPHON341REGISTRY|1|freeze_sha256={freeze}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw"){return Err("REGISTRY_HEADER_HOLD".into())}
 let mut prev=sha(format!("{hdr}\n").as_bytes())?;let mut heads=vec![prev.clone()];
 let mut seen=std::collections::HashSet::new();
 for (i,line) in lines.enumerate(){
  let n=i.checked_add(1).ok_or("SEQ_OVERFLOW_HOLD")?;
  let c=field(line,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?;
  if !hex(c)||!seen.insert(c){return Err("CHALLENGE_REPLAY_HOLD".into())}
  let body=format!("SAPPHON341|1|sequence={n}|challenge={c}|previous={prev}|freeze_sha256={freeze}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
  let actual=format!("{body}|sha256={}",sha(body.as_bytes())?);
  if line!=actual{return Err("REGISTRY_CHAIN_HOLD".into())}
  prev=sha(body.as_bytes())?;heads.push(prev.clone());
 }
 Ok(History{freeze,heads})
}
fn receipt(highwater:usize,head:&str,freeze:&str)->Result<String,String>{
 let body=format!("SAPPHON342RECEIPT|1|highwater={highwater}|head={head}|freeze_sha256={freeze}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n");
 Ok(format!("{body}RECEIPT_SHA256|{}\n",sha(body.as_bytes())?))
}
fn capture(reg:&Path)->Result<String,String>{
 let b=read(reg,CAP)?;let h=history(&b)?;let n=h.heads.len()-1;
 let r=receipt(n,&h.heads[n],&h.freeze)?;
 Ok(format!("{}PIN_SHA256|{}",r,sha(r.as_bytes())?))
}
fn verify(reg:&Path,receipt_file:&Path,external_pin:&str)->Result<String,String>{
 if !hex(external_pin){return Err("EXTERNAL_PIN_FORMAT_HOLD".into())}
 let bytes=read(receipt_file,2048)?;
 if sha(&bytes)?!=external_pin{return Err("OUTSIDE_PIN_MISMATCH_HOLD".into())}
 let t=std::str::from_utf8(&bytes).map_err(|_|"RECEIPT_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("RECEIPT_FORMAT_HOLD".into())}
 let first=t.lines().next().unwrap();
 let highwater=field(first,"highwater").ok_or("RECEIPT_HIGHWATER_HOLD")?;
 let n:usize=highwater.parse().map_err(|_|"RECEIPT_INDEX_HOLD")?;
 if n.to_string()!=highwater{return Err("RECEIPT_INDEX_CANONICAL_HOLD".into())}
 let head=field(first,"head").ok_or("RECEIPT_HEAD_HOLD")?;
 let freeze=field(first,"freeze_sha256").ok_or("RECEIPT_FREEZE_HOLD")?;
 if !hex(head)||!hex(freeze)||t!=receipt(n,head,freeze)?{return Err("RECEIPT_CANONICAL_HOLD".into())}
 let current=history(&read(reg,CAP)?)?;
 if current.freeze!=freeze{return Err("FROZEN_REFERENCE_CHANGED_HOLD".into())}
 if n>=current.heads.len(){return Err("HIGHWATER_ROLLBACK_HOLD".into())}
 if current.heads[n]!=head{return Err("PINNED_PREFIX_REPLACED_HOLD".into())}
 let now=current.heads.len()-1;
 Ok(format!("SAPPHON342|1|comparison=PINNED_PREFIX_MATCHES|external_pin=CALLER_SUPPLIED_UNVERIFIED|pinned_highwater={n}|local_highwater={now}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("capture"),3)=>capture(Path::new(&a[2])),
 (Some("verify"),5)=>verify(Path::new(&a[2]),Path::new(&a[3]),&a[4]),
 _=>Err("USAGE capture <registry341> | verify <registry341> <receipt342> <independently_retained_receipt_sha256>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn head(f:&str)->String{format!("SAPPHON341REGISTRY|1|freeze_sha256={f}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n")}
 fn extend(h:&str,challenge:&str,freeze:&str,n:usize,prev:&str)->String{
  let body=format!("SAPPHON341|1|sequence={n}|challenge={challenge}|previous={prev}|freeze_sha256={freeze}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
  format!("{h}{body}|sha256={}\n",sha(body.as_bytes()).unwrap())
 }
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn prefix_and_append(){let f="a".repeat(64);let h=head(&f);let h0=history(h.as_bytes()).unwrap();let one=extend(&h,&"b".repeat(64),&f,1,&h0.heads[0]);let h1=history(one.as_bytes()).unwrap();assert_eq!(h1.heads.len(),2);assert_eq!(h1.heads[0],h0.heads[0]);let two=extend(&one,&"c".repeat(64),&f,2,&h1.heads[1]);let h2=history(two.as_bytes()).unwrap();assert_eq!(h2.heads.len(),3);assert_eq!(h2.heads[1],h1.heads[1])}
 #[test]fn damaged_and_replayed(){let f="a".repeat(64);let h=head(&f);let prev=history(h.as_bytes()).unwrap().heads[0].clone();let one=extend(&h,&"b".repeat(64),&f,1,&prev);assert!(history(one[..one.len()-1].as_bytes()).is_err());let prev2=history(one.as_bytes()).unwrap().heads[1].clone();let duplicate=extend(&one,&"b".repeat(64),&f,2,&prev2);assert!(history(duplicate.as_bytes()).is_err());let altered=one.replace("challenge=", "challenge=X");assert!(history(altered.as_bytes()).is_err())}
 #[test]fn receipt_canonical(){let f="a".repeat(64);let h="b".repeat(64);let r=receipt(1,&h,&f).unwrap();assert!(r.starts_with("SAPPHON342RECEIPT|1|"));assert_eq!(r.lines().count(),2)}
}