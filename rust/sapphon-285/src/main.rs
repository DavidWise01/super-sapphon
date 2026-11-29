//! SAPPHON-285: read-only native reconciliation. Never creates or writes state.
//! Source-owned hashes are not independently authenticated remote custody.
use std::{env,fs::{self,File,OpenOptions},io::Read,os::fd::AsRawFd,path::Path,process::{Command,exit}};
unsafe extern "C" {fn flock(fd:i32,op:i32)->i32;}
struct Shared(File);
impl Shared {
 fn acquire(dir:&Path)->Result<Self,String>{
  // Existing lock only: no create, no truncate, no repair.
  let f=OpenOptions::new().read(true).open(dir.join("intent.lock")).map_err(|_|"INTENT_LOCK_ABSENT")?;
  if unsafe{flock(f.as_raw_fd(),1)}!=0{return Err("INTENT_SHARED_LOCK_FAILED".into());}
  Ok(Self(f))
 }
}
impl Drop for Shared{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn digest(b:&[u8])->Result<String,String>{
 use std::io::Write;use std::process::Stdio;
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_UNAVAILABLE")?;
 p.stdin.take().ok_or("HASH_STDIN")?.write_all(b).map_err(|_|"HASH_INPUT")?;
 let o=p.wait_with_output().map_err(|_|"HASH_WAIT")?;
 if !o.status.success(){return Err("HASH_FAILED".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"HASH_ENCODING")?;
 let h=s.split_whitespace().next().ok_or("HASH_EMPTY")?;
 if !hex64(h){return Err("HASH_INVALID".into());}
 Ok(h.into())
}
fn read(dir:&Path,name:&str,limit:u64)->Result<Option<String>,String>{
 let path=dir.join(name);
 let meta=match fs::symlink_metadata(&path){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(_)=>return Err(format!("FILE_METADATA:{name}"))};
 if !meta.is_file()||meta.file_type().is_symlink()||meta.len()>limit{return Err(format!("FILE_TYPE_OR_SIZE:{name}"));}
 let mut b=String::new();
 File::open(path).map_err(|_|format!("FILE_OPEN:{name}"))?.take(limit+1).read_to_string(&mut b).map_err(|_|format!("FILE_READ:{name}"))?;
 if b.len() as u64>limit||!b.ends_with('\n'){return Err(format!("FILE_TRUNCATED:{name}"));}
 Ok(Some(b))
}
#[derive(Debug,PartialEq,Eq)]
enum Class{Prepared,NoRow,MatchedRow,Conflict,AckConfirmed,Indeterminate}
impl Class{fn name(&self)->&'static str{match self{Self::Prepared=>"PREPARED",Self::NoRow=>"NO_ROW",Self::MatchedRow=>"MATCHED_ROW",Self::Conflict=>"CONFLICT",Self::AckConfirmed=>"ACK_CONFIRMED",Self::Indeterminate=>"INDETERMINATE"}}}
#[derive(Debug)]
struct Report{class:Class,reason:String,intent:String,attempt:String,ack:String,observed:String}
fn report(class:Class,reason:&str,i:&str,a:&str,k:&str,o:&str)->Report{Report{class,reason:reason.into(),intent:i.into(),attempt:a.into(),ack:k.into(),observed:o.into()}}
fn reconcile(dir:&Path,writer:&Path)->Report{
 let mut i="ABSENT".to_string();let mut a="ABSENT".to_string();let mut k="ABSENT".to_string();let mut o="NONE".to_string();
 macro_rules! fail{($why:expr)=>{return report(Class::Indeterminate,$why,&i,&a,&k,&o)}}
 if !dir.is_dir(){fail!("STATE_DIR_MISSING");}
 let _guard=match Shared::acquire(dir){Ok(g)=>g,Err(e)=>fail!(&e)};
 let raw=match read(dir,"transaction.intent",4096){Ok(Some(s))=>s,Ok(None)=>fail!("INTENT_MISSING"),Err(e)=>fail!(&e)};
 i=match digest(raw.as_bytes()){Ok(x)=>x,Err(e)=>fail!(&e)};
 let f:Vec<_>=raw.trim_end_matches('\n').split('|').collect();
 if f.len()!=6||f[0]!="SAPPHON284"||f[1]!="1"||!f[2..].iter().all(|v|hex64(v))||f[2]==f[3]{fail!("INTENT_SCHEMA");}
 let attempt=match read(dir,"transaction.attempt",4096){Ok(v)=>v,Err(e)=>fail!(&e)};
 if let Some(ref s)=attempt{
  a=match digest(s.as_bytes()){Ok(x)=>x,Err(e)=>fail!(&e)};
  if s!=&format!("ATTEMPT|{i}\n"){fail!("ATTEMPT_INTENT_MISMATCH");}
 }
 let ack=match read(dir,"transaction.ack",4096){Ok(v)=>v,Err(e)=>fail!(&e)};
 if let Some(ref s)=ack{k=match digest(s.as_bytes()){Ok(x)=>x,Err(e)=>fail!(&e)};}
 // Validate full native 283 ledger before classifying a candidate match.
 let check=Command::new(writer).arg("audit").arg(dir).output();
 match check{Ok(x) if x.status.success()=>{},Ok(_)=>fail!("LEDGER_NATIVE_AUDIT_REJECTED"),Err(_)=>fail!("LEDGER_NATIVE_AUDITOR_UNAVAILABLE")}
 let ledger=match read(dir,"key-ledger.log",65536){Ok(Some(v))=>v,Ok(None)=>fail!("LEDGER_MISSING"),Err(e)=>fail!(&e)};
 let rows:Vec<Vec<&str>>=ledger.lines().map(|l|l.split('|').collect()).collect();
 if rows.is_empty()||rows.iter().any(|r|r.len()!=7){fail!("LEDGER_SCHEMA");}
 let ancestors:Vec<usize>=rows.iter().enumerate().filter(|(_,r)|r[6]==f[5]&&r[3]==f[2]).map(|(j,_)|j).collect();
 if ancestors.len()!=1{fail!("INTENT_ANCESTOR_MISSING_OR_AMBIGUOUS");}
 let n=ancestors[0];
 let successor=&rows[n+1..];
 let state=if successor.is_empty(){Class::NoRow}
 else if successor.len()==1&&successor[0][1]=="ROTATE"&&successor[0][2]==f[2]&&successor[0][3]==f[3]&&successor[0][4]==f[4]&&successor[0][5]==f[5]{
  o=successor[0][6].into();Class::MatchedRow
 }else{
  o=successor.last().map(|r|r[6]).unwrap_or("NONE").into();Class::Conflict
 };
 if attempt.is_none(){
  if ack.is_some(){fail!("ACK_WITHOUT_ATTEMPT");}
  return if state==Class::NoRow{report(Class::Prepared,"NO_ATTEMPT",&i,&a,&k,&o)}
  else{report(Class::Conflict,"ROW_WITHOUT_ATTEMPT",&i,&a,&k,&o)};
 }
 if let Some(ref ack_body)=ack{
  if state!=Class::MatchedRow{fail!("ACK_WITHOUT_EXACT_ROW");}
  if ack_body!=&format!("SAPPHON284ACK|1|{i}|{o}\n"){fail!("ACK_MISMATCH");}
  return report(Class::AckConfirmed,"SOURCE_OWNED_ACK_ONLY",&i,&a,&k,&o);
 }
 let reason=match state{Class::NoRow=>"ATTEMPT_WITHOUT_ROW",Class::MatchedRow=>"EXACT_ROW_WITHOUT_ACK",_=>"SUCCESSOR_CONFLICT"};
 report(state,reason,&i,&a,&k,&o)
}
fn main(){
 let args:Vec<String>=env::args().collect();
 if args.len()!=4||args[1]!="audit"{eprintln!("HOLD:USAGE audit <state_dir> <rust283>");exit(2);}
 let r=reconcile(Path::new(&args[2]),Path::new(&args[3]));
 println!("SAPPHON285|1|class={}|reason={}|intent_sha256={}|attempt_sha256={}|ack_sha256={}|observed_head={}|quarantine=HOLD|recovery_authorized=false|lock_cleared=false|independent_witnesses=0|independent_admission=DENY|winner=NONE|watermark=.dlw",r.class.name(),r.reason,r.intent,r.attempt,r.ack,r.observed);
 if r.class==Class::Indeterminate {exit(2);}
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn classification_labels(){assert_eq!(Class::MatchedRow.name(),"MATCHED_ROW");assert_eq!(Class::Indeterminate.name(),"INDETERMINATE");}
 #[test]fn strict_hex(){assert!(hex64(&"a".repeat(64)));assert!(!hex64(&"A".repeat(64)));assert!(!hex64("abc"));}
 #[test]fn sha_known(){assert_eq!(digest(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn no_creating_missing_lock(){let root=std::env::temp_dir().join(format!("sapphon285-missing-{}",std::process::id()));let _=std::fs::remove_dir_all(&root);std::fs::create_dir(&root).unwrap();assert!(Shared::acquire(&root).is_err());assert!(!root.join("intent.lock").exists());std::fs::remove_dir(&root).unwrap();}
}
