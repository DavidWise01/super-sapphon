//! SAPPHON-314: bounded persistent signed challenge consumption with a caller-pinned
//! custodian enrollment and real SAPPHON-313 Ed25519/continuity revalidation.
//! Local controller claims are not independently authenticated. Always HOLD.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{Command,Stdio,exit}};
unsafe extern "C"{fn flock(fd:i32,operation:i32)->i32;}
struct Lock(File);
impl Lock{
 fn acquire(dir:&Path)->Result<Self,String>{
  if !dir.is_dir(){return Err("REGISTRY_DIRECTORY_MISSING_HOLD".into());}
  let p=dir.join("challenge.lock");
  if p.symlink_metadata().is_ok_and(|m|m.file_type().is_symlink()){return Err("LOCK_SYMLINK_HOLD".into());}
  let f=OpenOptions::new().read(true).write(true).create(true).open(&p).map_err(|_|"LOCK_OPEN_HOLD")?;
  if unsafe{flock(f.as_raw_fd(),2)}!=0{return Err("LOCK_FAILED_HOLD".into());}
  Ok(Self(f))
 }
}
impl Drop for Lock{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn controller(s:&str)->bool{!s.is_empty()&&s.len()<=48&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn hash(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(bytes).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_RACE_OR_SIZE_HOLD".into());}Ok(b)
}
fn enrollment(pubkey:&Path,who:&str)->Result<String,String>{
 if !controller(who){return Err("CONTROLLER_ID_INVALID_HOLD".into());}
 let pubhash=hash(&read(pubkey,8192)?)?;
 let body=format!("SAPPHON314ENROLL|1|controller={who}|public_key_sha256={pubhash}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 Ok(format!("{body}ENROLL_SHA256|{}\n",hash(body.as_bytes())?))
}
fn validate_enrollment(path:&Path,pubkey:&Path,pinned_enroll:&str,pinned_key:&str)->Result<String,String>{
 if !h64(pinned_enroll)||!h64(pinned_key){return Err("TRUST_PIN_FORMAT_HOLD".into());}
 let keybytes=read(pubkey,8192)?;
 if hash(&keybytes)?!=pinned_key{return Err("PINNED_PUBLIC_KEY_REPLACED_HOLD".into());}
 let b=read(path,2048)?;
 if hash(&b)?!=pinned_enroll{return Err("PINNED_ENROLLMENT_REPLACED_HOLD".into());}
 let txt=String::from_utf8(b.clone()).map_err(|_|"ENROLL_UTF8_HOLD")?;
 let who=txt.lines().next().and_then(|l|l.split('|').find_map(|x|x.strip_prefix("controller="))).ok_or("ENROLL_CONTROLLER_MISSING_HOLD")?;
 if txt!=enrollment(pubkey,who)?{return Err("ENROLL_SCHEMA_OR_DIGEST_HOLD".into());}
 Ok(who.into())
}
#[derive(Clone)]
struct Row{nonce:String,head:String}
fn make_row(seq:usize,nonce:&str,enrollment:&str,key:&str,rec:&str,sig:&str,prev:&str)->Result<String,String>{
 if ![nonce,enrollment,key,rec,sig,prev].iter().all(|x|h64(x)){return Err("ROW_HASH_FORMAT_HOLD".into());}
 let body=format!("SAPPHON314|1|{seq}|{nonce}|{enrollment}|{key}|{rec}|{sig}|{prev}");
 Ok(format!("{body}|{}\n",hash(body.as_bytes())?))
}
fn history(dir:&Path)->Result<Vec<Row>,String>{
 let path=dir.join("signed-challenges.log");
 if !path.exists(){return Ok(vec![]);}
 let b=read(&path,1048576)?;
 if b.is_empty()||!b.ends_with(b"\n"){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let s=String::from_utf8(b).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let mut previous="0".repeat(64);let mut rows:Vec<Row>=vec![];
 for line in s.lines(){
  if rows.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
  let f:Vec<_>=line.split('|').collect();
  if f.len()!=10||f[0]!="SAPPHON314"||f[1]!="1"||f[2]!=(rows.len()+1).to_string()||
   !f[3..].iter().all(|v|h64(v))||f[8]!=previous||
   hash(f[..9].join("|").as_bytes())?!=f[9]||
   rows.iter().any(|r|r.nonce==f[3]){
   return Err("LEDGER_SCHEMA_CHAIN_OR_REPLAY_HOLD".into());
  }
  previous=f[9].into();rows.push(Row{nonce:f[3].into(),head:previous.clone()});
 }
 Ok(rows)
}
fn detached(rows:&[Row])->Result<String,String>{
 let head=rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
 let body=format!("SAPPHON314ANCHOR|1|rows={}|head={head}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",rows.len());
 Ok(format!("{body}ANCHOR_SHA256|{}\n",hash(body.as_bytes())?))
}
fn append(dir:&Path,rows:&[Row],line:&str)->Result<(),String>{
 let path=dir.join("signed-challenges.log");
 let mut out=if rows.is_empty(){OpenOptions::new().write(true).create_new(true).open(&path).map_err(|_|"LEDGER_CREATE_COLLISION_HOLD")?}
 else{OpenOptions::new().append(true).open(&path).map_err(|_|"LEDGER_APPEND_FAILED_HOLD")?};
 out.write_all(line.as_bytes()).and_then(|_|out.sync_all()).map_err(|_|"LEDGER_SYNC_HOLD")?;
 File::open(dir).and_then(|f|f.sync_all()).map_err(|_|"DIRECTORY_SYNC_HOLD")?;
 Ok(())
}
fn attest(a:&[String])->Result<(),String>{
 let out=Command::new(&a[10]).arg("verify").args([&a[7],&a[8],&a[4],&a[6],&a[11],&a[12],&a[9]])
  .args(&a[13..26]).output().map_err(|_|"NATIVE313_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE313_SIGNATURE_OR_CONTINUITY_REJECTED_HOLD".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"NATIVE313_UTF8_HOLD")?;
 if s.lines().count()!=1||!s.starts_with("SAPPHON313|1|signature=VALID_ED25519|continuity=FROZEN_MINORITY_CONTINUES_HOLD|")||
 !["|independent_custody=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|s.contains(v)){
  return Err("NATIVE313_SECURITY_SCHEMA_HOLD".into());
 }
 Ok(())
}
fn operation(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("enroll"),5) if a[4]=="stdout"=>Ok(enrollment(Path::new(&a[2]),&a[3])?.trim_end_matches('\n').into()),
  (Some("accept"),26)=>{
   let d=Path::new(&a[2]);let _lock=Lock::acquire(d)?;
   let prev=history(d)?;
   let who=validate_enrollment(Path::new(&a[3]),Path::new(&a[4]),&a[5],&a[6])?;
   if !h64(&a[9]){return Err("CHALLENGE_FORMAT_HOLD".into());}
   if prev.iter().any(|r|r.nonce==a[9]){return Err("CHALLENGE_REPLAY_ACROSS_RESTART_HOLD".into());}
   if prev.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
   attest(a)?;
   let receipt=hash(&read(Path::new(&a[7]),2048)?)?;
   let sig=read(Path::new(&a[8]),64)?;
   if sig.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into());}
   let signature=hash(&sig)?;
   let tip=prev.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
   let row=make_row(prev.len()+1,&a[9],&a[5],&a[6],&receipt,&signature,&tip)?;
   append(d,&prev,&row)?;
   Ok(format!("SAPPHON314|1|record=SIGNED_CHALLENGE_CONSUMED_SOURCE_OWNED|controller={who}|rows={}|head={}|challenge={}|public_key_sha256={}|enrollment_sha256={}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prev.len()+1,row.trim().rsplit('|').next().unwrap_or("NONE"),a[9],a[6],a[5]))
  },
  (Some("audit"),3)|(Some("audit"),4)=>{
   let d=Path::new(&a[2]);let _lock=Lock::acquire(d)?;
   let rows=history(d)?;let head=rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
   if a.len()==4&&a[3]!=head{return Err("EXPECTED_HIGHWATER_MISMATCH_HOLD".into());}
   Ok(format!("SAPPHON314|1|audit=VALID_SOURCE_OWNED|rows={}|head={head}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len()))
  },
  (Some("capture"),4) if a[3]=="stdout"=>{
   let _lock=Lock::acquire(Path::new(&a[2]))?;
   Ok(detached(&history(Path::new(&a[2]))?)?.trim_end_matches('\n').into())
  },
  (Some("readback"),4)=>{
   let _lock=Lock::acquire(Path::new(&a[2]))?;
   let rows=history(Path::new(&a[2]))?;
   if read(Path::new(&a[3]),2048)?!=detached(&rows)?.as_bytes(){return Err("DETACHED_HIGHWATER_MISMATCH_HOLD".into());}
   Ok(format!("SAPPHON314|1|readback=EXACT_SOURCE_OWNED|rows={}|head={}|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len(),rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64))))
  },
  _=>Err("USAGE enroll <pub> <controller> stdout | accept <registry> <enrollment> <pub> <pinned_enrollment_sha256> <pinned_pub_sha256> <receipt> <signature> <nonce64> <rust313> <snapshot> <freeze> <rust312> <rust311> <rust308> <rust307> <A> <tipA> <cpA> <B> <tipB> <cpB> <C> <tipC> <cpC> | audit <registry> [expected_head] | capture <registry> stdout | readback <registry> <anchor>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operation(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn hash_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn identity(){assert!(controller("Custodian_A"));assert!(!controller("../Bad"));}
 #[test]fn nonce(){assert!(h64(&"f".repeat(64)));assert!(!h64("incorrect"));}
 #[test]fn row_canonical(){let r=make_row(1,&"a".repeat(64),&"b".repeat(64),&"c".repeat(64),&"d".repeat(64),&"e".repeat(64),&"0".repeat(64)).unwrap();assert_eq!(r.trim().split('|').count(),10);}
}
