//! SAPPHON-304 — persistent source-owned challenge issuance and consume-once registry.
//! A source-owned local registry is not a remote independent challenge authority.
//! All evidence and recovery remain HOLD.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{Command,Stdio,exit}};
unsafe extern "C" {fn flock(fd:i32,operation:i32)->i32;}
struct Guard(File);
impl Guard{
 fn take(dir:&Path)->Result<Self,String>{
  if !dir.is_dir(){return Err("DIRECTORY_MISSING_HOLD".into());}
  let p=dir.join("challenge.lock");
  if p.symlink_metadata().is_ok_and(|m|m.file_type().is_symlink()){return Err("LOCK_SYMLINK_HOLD".into());}
  let f=OpenOptions::new().read(true).write(true).create(true).open(p).map_err(|_|"LOCK_OPEN_HOLD")?;
  if unsafe{flock(f.as_raw_fd(),2)}!=0{return Err("LOCK_FAILED_HOLD".into());}Ok(Self(f))
 }
}
impl Drop for Guard{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn identity(s:&str)->bool{!s.is_empty()&&s.len()<=48&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("HASH_STDIN_HOLD")?.write_all(bytes).map_err(|_|"HASH_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"HASH_WAIT_HOLD")?;
 if !o.status.success(){return Err("HASH_FAILED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"HASH_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("HASH_EMPTY_HOLD")?;
 if !h64(h){return Err("HASH_MALFORMED_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_OR_SIZE_HOLD".into());}
 let mut b=vec![];File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_RACE_OR_OVERSIZE_HOLD".into());}Ok(b)
}
#[derive(Clone)]
struct Row{kind:String,controller:String,nonce:String,pin:String,receipt:String,sig:String,head:String}
fn make_row(i:usize,kind:&str,controller:&str,nonce:&str,pin:&str,receipt:&str,sig:&str,prev:&str)->Result<String,String>{
 let b=format!("SAPPHON304|1|{i}|{kind}|{controller}|{nonce}|{pin}|{receipt}|{sig}|{prev}");
 Ok(format!("{b}|{}\n",sha(b.as_bytes())?))
}
fn rows(dir:&Path)->Result<Vec<Row>,String>{
 let path=dir.join("challenges.log");
 if !path.exists(){return Ok(vec![]);}
 let data=read(&path,1048576)?;
 if data.is_empty()||!data.ends_with(b"\n"){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let s=String::from_utf8(data).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let mut out:Vec<Row>=vec![];let mut prev="0".repeat(64);
 for line in s.lines(){
  if out.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
  let f:Vec<_>=line.split('|').collect();
  if f.len()!=11||f[0]!="SAPPHON304"||f[1]!="1"||
  f[2].parse::<usize>().ok()!=Some(out.len()+1)||f[2]!=(out.len()+1).to_string()||
  !["ISSUE","CONSUME"].contains(&f[3])||!identity(f[4])||!f[5..].iter().all(|x|h64(x))||
  f[9]!=prev||sha(f[..10].join("|").as_bytes())?!=f[10]{return Err("LEDGER_SCHEMA_OR_CHAIN_HOLD".into());}
  if f[3]=="ISSUE"&&(f[7]!="0".repeat(64)||f[8]!="0".repeat(64)){return Err("ISSUE_RESERVED_FIELDS_HOLD".into());}
  let row=Row{kind:f[3].into(),controller:f[4].into(),nonce:f[5].into(),pin:f[6].into(),receipt:f[7].into(),sig:f[8].into(),head:f[10].into()};
  if row.kind=="ISSUE"&&out.iter().any(|r|r.nonce==row.nonce){return Err("ISSUANCE_DUPLICATE_IN_HISTORY_HOLD".into());}
  if row.kind=="CONSUME"{
   let issuance=out.iter().find(|r|r.kind=="ISSUE"&&r.nonce==row.nonce).ok_or("CONSUME_WITHOUT_ISSUE_HOLD")?;
   if issuance.controller!=row.controller||issuance.pin!=row.pin||out.iter().any(|r|r.kind=="CONSUME"&&r.nonce==row.nonce){return Err("CONSUME_REPLAY_IN_HISTORY_HOLD".into());}
  }
  prev=f[10].into();out.push(row);
 }
 Ok(out)
}
fn append(dir:&Path,rows:&[Row],line:&str)->Result<(),String>{
 let p=dir.join("challenges.log");
 let mut f=if rows.is_empty(){OpenOptions::new().write(true).create_new(true).open(&p).map_err(|_|"LEDGER_CREATE_COLLISION_HOLD")?}
 else{OpenOptions::new().append(true).open(&p).map_err(|_|"LEDGER_APPEND_OPEN_HOLD")?};
 f.write_all(line.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|"LEDGER_SYNC_HOLD")?;
 File::open(dir).and_then(|f|f.sync_all()).map_err(|_|"DIRECTORY_SYNC_HOLD")?;
 Ok(())
}
fn field<'a>(s:&'a str,key:&str)->Option<&'a str>{
 let pref=format!("{key}=");s.trim().split('|').find_map(|v|v.strip_prefix(&pref))
}
fn consume_native303(a:&[String])->Result<(),String>{
 // after consume <registry>: 303, challenge, sig, pin, enrollment, pub, 302, 300, 299, 298, A,anchorA,B,anchorB,C,anchorC,pinNonce,custodyNonce
 let out=Command::new(&a[3]).arg("verify").args(&a[4..21]).output().map_err(|_|"NATIVE303_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE303_SIGNED_RESPONSE_REJECTED_HOLD".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"NATIVE303_UTF8_HOLD")?;
 if s.lines().count()!=1||!s.starts_with("SAPPHON303|1|signature=VALID_ED25519|highwater=EXACT_CALLER_PINNED|")||
 !s.contains("|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|"){
  return Err("NATIVE303_UNTRUSTED_HOLD".into());
 }
 Ok(())
}
fn anchor(rows:&[Row])->Result<String,String>{
 let head=rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
 let body=format!("SAPPHON304ANCHOR|1|rows={}|head={head}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|decision=HOLD|watermark=.dlw\n",rows.len());
 Ok(format!("{body}ANCHOR_SHA256|{}\n",sha(body.as_bytes())?))
}
fn operate(a:&[String])->Result<String,String>{
 if a.len()<3{return Err("USAGE issue|consume|audit|capture|readback".into());}
 let dir=Path::new(&a[2]);let _lock=Guard::take(dir)?;let prior=rows(dir)?;
 let head=prior.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
 match (a[1].as_str(),a.len()){
  ("issue",6)=>{
   let who=&a[4];let nonce=&a[5];
   if !identity(who)||!h64(nonce){return Err("ISSUE_ARGUMENT_FORMAT_HOLD".into());}
   if prior.iter().any(|r|r.nonce==*nonce){return Err("ISSUE_NONCE_ALREADY_OBSERVED_HOLD".into());}
   if prior.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
   let pin=sha(&read(Path::new(&a[3]),2048)?)?;
   let line=make_row(prior.len()+1,"ISSUE",who,nonce,&pin,&"0".repeat(64),&"0".repeat(64),&head)?;
   append(dir,&prior,&line)?;
   Ok(format!("SAPPHON304|1|event=CHALLENGE_ISSUED_SOURCE_OWNED|rows={}|head={}|challenge={nonce}|pin_sha256={pin}|controller={who}|independent_authentication=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()+1,line.trim().split('|').last().unwrap_or("NONE")))
  },
  ("consume",21)=>{
   let nonce=&a[20];
   let issue=prior.iter().find(|r|r.kind=="ISSUE"&&r.nonce==*nonce).ok_or("CHALLENGE_NEVER_ISSUED_HOLD")?;
   if prior.iter().any(|r|r.kind=="CONSUME"&&r.nonce==*nonce){return Err("CHALLENGE_ALREADY_CONSUMED_HOLD".into());}
   if prior.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
   let pin=sha(&read(Path::new(&a[6]),2048)?)?;
   if issue.pin!=pin{return Err("ISSUED_PIN_DIGEST_CHANGED_HOLD".into());}
   let receipt=read(Path::new(&a[4]),2048)?;
   let rec_text=String::from_utf8(receipt.clone()).map_err(|_|"RECEIPT_UTF8_HOLD")?;
   if field(&rec_text,"controller")!=Some(issue.controller.as_str())||
   field(&rec_text,"challenge")!=Some(nonce.as_str()){return Err("RECEIPT_CONTROLLER_OR_NONCE_MISMATCH_HOLD".into());}
   consume_native303(a)?;
   let sig=read(Path::new(&a[5]),64)?;
   if sig.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into());}
   let rec_hash=sha(&receipt)?;let sig_hash=sha(&sig)?;
   let line=make_row(prior.len()+1,"CONSUME",&issue.controller,nonce,&pin,&rec_hash,&sig_hash,&head)?;
   append(dir,&prior,&line)?;
   Ok(format!("SAPPHON304|1|event=SIGNED_CHALLENGE_CONSUMED_SOURCE_OWNED|rows={}|head={}|challenge={nonce}|receipt_sha256={rec_hash}|signature_sha256={sig_hash}|independent_authentication=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()+1,line.trim().split('|').last().unwrap_or("NONE")))
  },
  ("audit",3)|("audit",4)=>{
   if a.len()==4&&a[3]!=head{return Err("EXPECTED_HIGHWATER_MISMATCH_HOLD".into());}
   let issues=prior.iter().filter(|r|r.kind=="ISSUE").count();
   let consumed=prior.iter().filter(|r|r.kind=="CONSUME").count();
   Ok(format!("SAPPHON304|1|audit=VALID_SOURCE_OWNED|rows={}|issued={issues}|consumed={consumed}|head={head}|independent_authentication=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()))
  },
  ("capture",4) if a[3]=="stdout"=>Ok(anchor(&prior)?.trim_end().into()),
  ("readback",4)=>{
   if read(Path::new(&a[3]),2048)?!=anchor(&prior)?.as_bytes(){return Err("DETACHED_HIGHWATER_MISMATCH_HOLD".into());}
   Ok(format!("SAPPHON304|1|readback=EXACT_SOURCE_OWNED|rows={}|head={head}|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()))
  },
  _=>Err("USAGE issue <registry> <pin> <controller> <nonce64> | consume <registry> <rust303> <challenge> <sig> <pin> <enroll> <pub> <rust302> <rust300> <rust299> <rust298> <A> <anchA> <B> <anchB> <C> <anchC> <pinNonce> <custodyNonce> | audit <registry> [expectedHead] | capture <registry> stdout | readback <registry> <anchor>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn canonical_row(){let r=make_row(1,"ISSUE","x",&"a".repeat(64),&"b".repeat(64),&"0".repeat(64),&"0".repeat(64),&"0".repeat(64)).unwrap();assert_eq!(r.trim().split('|').count(),11);}
 #[test]fn invalid_identity(){assert!(!identity("../x"));assert!(identity("lab_A"));}
 #[test]fn nonce_bounded(){assert!(h64(&"f".repeat(64)));assert!(!h64("bad"));}
}
