//! SAPPHON-334: persisted replay-safe challenges over source-owned SAPPHON-333
//! frozen signed-minority observation, caller-retained freeze fingerprint, and ledger tip.
//! This is NOT independently authenticated custody, challenge issuance, or quorum.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{Command,Stdio,exit}};
unsafe extern "C" {fn flock(fd:i32,op:i32)->i32;}
struct Lock(File);
impl Lock {
 fn take(dir:&Path)->Result<Self,String>{
  if !dir.is_dir(){return Err("REGISTRY_DIRECTORY_MISSING_HOLD".into());}
  let p=dir.join("signed-minority-challenges-334.lock");
  if p.symlink_metadata().is_ok_and(|m|m.file_type().is_symlink()){return Err("LOCK_SYMLINK_HOLD".into());}
  let f=OpenOptions::new().read(true).write(true).create(true).open(p).map_err(|_|"LOCK_OPEN_HOLD")?;
  if unsafe{flock(f.as_raw_fd(),2)}!=0{return Err("LOCK_ACQUIRE_HOLD".into());}Ok(Self(f))
 }
}
impl Drop for Lock{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_INPUT_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut out=vec![];File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut out).map_err(|_|"FILE_READ_HOLD")?;
 if out.len() as u64>cap{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(out)
}
#[derive(Clone)]struct Row{nonce:String,head:String,freeze:String}
fn entry(seq:usize,nonce:&str,freeze:&str,assess:&str,prev:&str)->Result<String,String>{
 if ![nonce,freeze,assess,prev].iter().all(|v|h64(v)){return Err("ROW_HASH_FORMAT_HOLD".into());}
 let body=format!("SAPPHON334|1|{seq}|{nonce}|{freeze}|{assess}|{prev}");
 Ok(format!("{body}|{}\n",hash(body.as_bytes())?))
}
fn history(dir:&Path)->Result<Vec<Row>,String>{
 let p=dir.join("signed-minority-challenges-334.log");
 if !p.exists(){return Ok(vec![]);}
 let b=read(&p,1048576)?;
 if b.is_empty()||!b.ends_with(b"\n"){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let txt=String::from_utf8(b).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let mut rows:Vec<Row>=vec![];let mut previous="0".repeat(64);
 for line in txt.lines(){
  if rows.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
  let f:Vec<_>=line.split('|').collect();
  if f.len()!=8||f[0]!="SAPPHON334"||f[1]!="1"||f[2]!=(rows.len()+1).to_string()||
   !f[3..].iter().all(|x|h64(x))||f[6]!=previous||
   hash(f[..7].join("|").as_bytes())?!=f[7]||
   rows.iter().any(|r|r.nonce==f[3])||
   rows.first().is_some_and(|r|r.freeze!=f[4]){
   return Err("LEDGER_CHAIN_REPLAY_OR_FREEZE_CONFLICT_HOLD".into());
  }
  previous=f[7].into();
  rows.push(Row{nonce:f[3].into(),head:previous.clone(),freeze:f[4].into()});
 }
 Ok(rows)
}
fn detached(rows:&[Row])->Result<String,String>{
 let tip=rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
 let frozen=rows.first().map(|r|r.freeze.clone()).unwrap_or_else(||"0".repeat(64));
 let body=format!("SAPPHON334ANCHOR|1|rows={}|head={tip}|freeze_sha256={frozen}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",rows.len());
 Ok(format!("{body}ANCHOR_SHA256|{}\n",hash(body.as_bytes())?))
}
fn append(dir:&Path,rows:&[Row],line:&str)->Result<(),String>{
 let p=dir.join("signed-minority-challenges-334.log");
 let mut f=if rows.is_empty(){OpenOptions::new().create_new(true).write(true).open(p).map_err(|_|"CREATE_COLLISION_HOLD")?}
 else{OpenOptions::new().append(true).open(p).map_err(|_|"APPEND_FAILED_HOLD")?};
 f.write_all(line.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|"LEDGER_SYNC_HOLD")?;
 File::open(dir).and_then(|f|f.sync_all()).map_err(|_|"DIRECTORY_SYNC_HOLD".into())
}
fn observe(a:&[String])->Result<String,String>{
 let ledger=Path::new(&a[2]);let _guard=Lock::take(ledger)?;let rows=history(ledger)?;
 if !h64(&a[3])||a[3]!=rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64)){
  return Err("EXPECTED_HIGHWATER_STALE_HOLD".into());
 }
 if !h64(&a[4])||!h64(&a[5]){return Err("PIN_OR_CHALLENGE_FORMAT_HOLD".into());}
 if rows.iter().any(|r|r.nonce==a[5]){return Err("CHALLENGE_REPLAY_ACROSS_SESSIONS_HOLD".into());}
 if rows.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
 let frozen=read(Path::new(&a[7]),2048)?;
 let freeze_hash=hash(&frozen)?;
 if freeze_hash!=a[4]{return Err("OUTSIDE_PINNED_FREEZE_REPLACED_HOLD".into());}
 if rows.first().is_some_and(|r|r.freeze!=freeze_hash){return Err("HISTORIC_FROZEN_MINORITY_SWITCH_HOLD".into());}
 let command=||->Result<Vec<u8>,String>{
  let out=Command::new(&a[6]).arg("assess").args(&a[7..25]).output().map_err(|_|"NATIVE333_UNAVAILABLE_HOLD")?;
  if !out.status.success(){return Err("NATIVE333_MINORITY_ANCESTRY_REJECTED_HOLD".into());}
  let txt=String::from_utf8(out.stdout.clone()).map_err(|_|"NATIVE333_UTF8_HOLD")?;
  if txt.lines().count()!=1||!txt.starts_with("SAPPHON333|1|assessment=FROZEN_SIGNED_MINORITY_C_SURVIVES_HOLD|")||
   !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|txt.contains(v)){
    return Err("NATIVE333_SECURITY_REJECTED_HOLD".into());
  }
  Ok(out.stdout)
 };
 let first=command()?;
 if frozen!=read(Path::new(&a[7]),2048)?||first!=command()?{
  return Err("NON_ATOMIC_OBSERVATION_CHANGED_HOLD".into());
 }
 let previous=rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
 let line=entry(rows.len()+1,&a[5],&freeze_hash,&hash(&first)?,&previous)?;
 append(ledger,&rows,&line)?;
 Ok(format!("SAPPHON334|1|record=FROZEN_SIGNED_MINORITY_CHALLENGE_RETAINED_HOLD|rows={}|challenge={}|freeze_sha256={freeze_hash}|head={}|outside_pin=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
 rows.len()+1,a[5],line.trim().rsplit('|').next().unwrap_or("NONE")))
}
fn run(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("observe"),25)=>observe(a),
  (Some("audit"),3)|(Some("audit"),4)=>{
   let _guard=Lock::take(Path::new(&a[2]))?;let rows=history(Path::new(&a[2]))?;
   let tip=rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
   if a.len()==4&&a[3]!=tip{return Err("EXPECTED_HIGHWATER_STALE_HOLD".into());}
   Ok(format!("SAPPHON334|1|audit=VALID_SOURCE_OWNED|rows={}|head={tip}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len()))
  },
  (Some("capture"),4) if a[3]=="stdout"=>{
   let _guard=Lock::take(Path::new(&a[2]))?;
   Ok(detached(&history(Path::new(&a[2]))?)?.trim_end().into())
  },
  (Some("readback"),4)=>{
   let _guard=Lock::take(Path::new(&a[2]))?;
   if read(Path::new(&a[3]),2048)?!=detached(&history(Path::new(&a[2]))?)?.as_bytes(){
    return Err("DETACHED_HIGHWATER_MISMATCH_HOLD".into());
   }
   Ok("SAPPHON334|1|readback=EXACT_SOURCE_OWNED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw".into())
  },
  _=>Err("USAGE observe <registry> <expected_head64> <outside_freeze_sha256> <challenge64> <rust323> <freeze323> <original_cpC> <original_refC> <rust322> <rust320> <rust319> <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB> <cpC> <refC> <dirC> <tipC> | audit <registry> [head] | capture <registry> stdout | readback <registry> <detached_anchor>".into())
 }
}
fn main(){let args:Vec<_>=env::args().collect();match run(&args){Ok(t)=>println!("{t}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn known_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn row_fields(){let r=entry(1,&"a".repeat(64),&"b".repeat(64),&"c".repeat(64),&"0".repeat(64)).unwrap();assert_eq!(r.trim().split('|').count(),8);}
}
