//! SAPPHON-327: frozen issuer-key rotation prefix across successive issuer generations.
//! A caller-retained reference is NOT externally authenticated custody. ALWAYS HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_INPUT_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut out=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut out).map_err(|_|"FILE_READ_HOLD")?;
 if out.len() as u64>cap{return Err("FILE_RACE_HOLD".into());}Ok(out)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{let q=format!("{k}=");s.trim().split('|').find_map(|x|x.strip_prefix(&q))}
struct History{rows:Vec<String>,head:String,current_key:String,raw:Vec<u8>}
fn history(bin:&Path,dir:&Path,anchor:&Path)->Result<History,String>{
 let source=dir.join("enrollment-rotations.log");
 let bytes=read(&source,1048576)?;
 if bytes.is_empty()||!bytes.ends_with(b"\n"){return Err("ISSUER_HISTORY_TRUNCATED_HOLD".into());}
 let native=|op:&str,extra:Option<&Path>|->Result<String,String>{
  let mut c=Command::new(bin);c.arg(op).arg(dir);if let Some(p)=extra{c.arg(p);}
  let out=c.output().map_err(|_|"NATIVE315_UNAVAILABLE_HOLD")?;
  if !out.status.success(){return Err(format!("NATIVE315_{op}_REJECTED_HOLD"));}
  String::from_utf8(out.stdout).map_err(|_|"NATIVE315_UTF8_HOLD".into())
 };
 let audit=native("audit",None)?;let back=native("readback",Some(anchor))?;
 let security=["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"];
 if audit.lines().count()!=1||back.lines().count()!=1||
 !audit.starts_with("SAPPHON315|1|audit=VALID_SOURCE_OWNED|")||
 !back.starts_with("SAPPHON315|1|readback=EXACT_SOURCE_OWNED|")||
 !security.iter().all(|s|audit.contains(s)&&back.contains(s)){
  return Err("NATIVE315_SECURITY_SCHEMA_HOLD".into());
 }
 if read(&source,1048576)?!=bytes{return Err("ISSUER_HISTORY_CHANGED_DURING_AUDIT_HOLD".into());}
 let t=String::from_utf8(bytes.clone()).map_err(|_|"ISSUER_UTF8_HOLD")?;
 let rows:Vec<String>=t.lines().map(str::to_owned).collect();
 let count=field(&audit,"rows").ok_or("ISSUER_ROWS_MISSING_HOLD")?.parse::<usize>().map_err(|_|"ISSUER_COUNT_HOLD")?;
 let head=field(&audit,"head").ok_or("ISSUER_HEAD_MISSING_HOLD")?;
 let current=field(&audit,"current_key").ok_or("ISSUER_KEY_MISSING_HOLD")?;
 if rows.is_empty()||rows.len()>1024||rows.len()!=count||!h64(head)||!h64(current)||
 rows.last().and_then(|r|r.rsplit('|').next())!=Some(head)||
 rows.last().and_then(|r|r.split('|').nth(6))!=Some(current)||
 field(&back,"rows")!=field(&audit,"rows"){return Err("NATIVE315_AUDIT_HEAD_MISMATCH_HOLD".into());}
 Ok(History{rows,head:head.into(),current_key:current.into(),raw:bytes})
}
fn checkpoint(h:&History,nonce:&str)->Result<String,String>{
 if !h64(nonce){return Err("CHALLENGE_FORMAT_HOLD".into());}
 let b=format!("SAPPHON327CHECKPOINT|1|rows={}|head={}|prefix_sha256={}|issuer_key_sha256={}|challenge={nonce}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",h.rows.len(),h.head,sha(&h.raw)?,h.current_key);
 Ok(format!("{b}CHECKPOINT_SHA256|{}\n",sha(b.as_bytes())?))
}
struct Freeze{rows:usize,head:String,prefix:String,key:String,nonce:String,seal:String}
fn parse(p:&Path)->Result<Freeze,String>{
 let b=read(p,2048)?;let t=String::from_utf8(b).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into());}
 let lines:Vec<_>=t.lines().collect();let f:Vec<_>=lines[0].split('|').collect();
 if f.len()!=16||f[0]!="SAPPHON327CHECKPOINT"||f[1]!="1"||
 f[7]!="custody=CALLER_RETAINED_UNVERIFIED"||f[8]!="independent_authentication=UNVERIFIED"||
 f[9]!="independent_witnesses=0"||f[10]!="quorum_authority=NONE"||
 f[11]!="admission=DENY"||f[12]!="winner=NONE"||f[13]!="recovery_authorized=false"||
 f[14]!="decision=HOLD"||f[15]!="watermark=.dlw"{return Err("CHECKPOINT_SCHEMA_HOLD".into());}
 let rn=field(lines[0],"rows").ok_or("CHECKPOINT_ROWS_MISSING_HOLD")?;
 let rows=rn.parse::<usize>().map_err(|_|"CHECKPOINT_COUNT_HOLD")?;
 if rows==0||rows>1024||rn!=rows.to_string(){return Err("CHECKPOINT_COUNT_BOUND_HOLD".into());}
 let digest=|k:&str|->Result<String,String>{
  let v=field(lines[0],k).ok_or("CHECKPOINT_HASH_MISSING_HOLD")?;
  if !h64(v){return Err("CHECKPOINT_HASH_FORMAT_HOLD".into());}Ok(v.into())
 };
 let head=digest("head")?;let prefix=digest("prefix_sha256")?;
 let key=digest("issuer_key_sha256")?;let nonce=digest("challenge")?;
 let seal=lines[1].strip_prefix("CHECKPOINT_SHA256|").ok_or("CHECKPOINT_SEAL_MISSING_HOLD")?;
 if !h64(seal)||sha(format!("{}\n",lines[0]).as_bytes())?!=seal{
  return Err("CHECKPOINT_SEAL_CHANGED_HOLD".into());
 }
 Ok(Freeze{rows,head,prefix,key,nonce,seal:seal.into()})
}
fn compare(f:&Freeze,h:&History,nonce:&str)->Result<String,String>{
 if !h64(nonce)||nonce!=f.nonce{return Err("SESSION_CHALLENGE_MISMATCH_HOLD".into());}
 if h.rows.len()<f.rows{return Err("ISSUER_REGISTRY_ROLLBACK_HOLD".into());}
 let ancestor=&h.rows[f.rows-1];
 if ancestor.rsplit('|').next()!=Some(f.head.as_str())||
 ancestor.split('|').nth(6)!=Some(f.key.as_str())||
 sha((h.rows[..f.rows].join("\n")+"\n").as_bytes())?!=f.prefix{
  return Err("ISSUER_ROTATION_ANCESTRY_REWRITTEN_HOLD".into());
 }
 let status=if h.rows.len()==f.rows{"EXACT_ISSUER_HISTORY_HOLD"}else{"APPEND_ONLY_ISSUER_ROTATION_HOLD"};
 Ok(format!("SAPPHON327|1|verification={status}|checkpoint_sha256={}|frozen_rows={}|current_rows={}|original_issuer_head={}|current_issuer_head={}|original_issuer_key={}|current_issuer_key={}|session_challenge={nonce}|historical_prefix=EXACT_SOURCE_OWNED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",f.seal,f.rows,h.rows.len(),f.head,h.head,f.key,h.current_key))
}
fn run(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("capture"),7) if a[6]=="stdout"=>
   Ok(checkpoint(&history(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]))?,&a[5])?.trim_end().into()),
  (Some("verify"),7)=>{
   let f=parse(Path::new(&a[2]))?;
   let h=history(Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]))?;
   compare(&f,&h,&a[6])
  },
  _=>Err("USAGE capture <rust315> <issuer_registry> <issuer_current_anchor> <nonce64> stdout | verify <frozen_checkpoint327> <rust315> <issuer_registry> <issuer_current_anchor> <nonce64>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn shape(){assert!(h64(&"b".repeat(64)));assert!(!h64("short"));}
}
