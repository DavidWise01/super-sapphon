//! SAPPHON-294: append-only source-owned receipt archive and detached readback.
//! Records contradictions rather than electing winners. Local self-hashes do
//! not authenticate independent custody or resist privileged full rollback.
use std::{collections::{BTreeSet,BTreeMap},env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{Command,Stdio,exit}};
unsafe extern "C"{fn flock(fd:i32,op:i32)->i32;}
struct Guard(File);
impl Guard{fn lock(dir:&Path)->Result<Self,String>{
 if !dir.is_dir(){return Err("ARCHIVE_DIRECTORY_MISSING_HOLD".into());}
 let f=OpenOptions::new().read(true).write(true).create(true).open(dir.join("receipt.lock")).map_err(|_|"LOCK_OPEN_HOLD")?;
 if unsafe{flock(f.as_raw_fd(),2)}!=0{return Err("LOCK_ACQUIRE_HOLD".into());}Ok(Self(f))
}}
impl Drop for Guard{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn safe(s:&str)->bool{!s.is_empty()&&s.len()<=40&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn digest(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA256_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("HASH_STDIN")?.write_all(b).map_err(|_|"HASH_INPUT")?;
 let out=p.wait_with_output().map_err(|_|"HASH_WAIT")?;
 if !out.status.success(){return Err("SHA256_FAILURE".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"SHA256_UTF8")?;
 let h=s.split_whitespace().next().ok_or("SHA256_EMPTY")?;
 if !hex64(h){return Err("SHA256_MALFORMED".into());}Ok(h.into())
}
fn file(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=Vec::new();
 File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(b)
}
#[derive(Clone)]
struct Row{seq:usize,who:String,nonce:String,anchor:String,enroll:String,receipt:String,signature:String,head:String}
fn row_text(seq:usize,who:&str,nonce:&str,anchor:&str,enroll:&str,receipt:&str,signature:&str,prev:&str)->Result<String,String>{
 let base=format!("SAPPHON294|1|{seq}|{who}|{nonce}|{anchor}|{enroll}|{receipt}|{signature}|{prev}");
 Ok(format!("{base}|{}\n",digest(base.as_bytes())?))
}
fn rows(dir:&Path)->Result<Vec<Row>,String>{
 let p=dir.join("receipts.log");
 if !p.exists(){return Ok(vec![]);}
 let b=file(&p,1048576)?;
 if b.is_empty()||b.last()!=Some(&b'\n'){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let s=String::from_utf8(b).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let mut result=vec![];let mut previous="0".repeat(64);
 for line in s.lines(){
  if result.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
  let f:Vec<_>=line.split('|').collect();
  if f.len()!=11||f[0]!="SAPPHON294"||f[1]!="1"{return Err("LEDGER_SCHEMA_HOLD".into());}
  let seq=f[2].parse::<usize>().map_err(|_|"SEQUENCE_INVALID_HOLD")?;
  if seq!=result.len()+1||seq.to_string()!=f[2]||!safe(f[3])||![f[4],f[5],f[6],f[7],f[8],f[9],f[10]].iter().all(|x|hex64(x)){return Err("LEDGER_FIELD_FORMAT_HOLD".into());}
  if f[9]!=previous||digest(f[..10].join("|").as_bytes())?!=f[10]{return Err("LEDGER_ANCESTRY_INVALID_HOLD".into());}
  result.push(Row{seq,who:f[3].into(),nonce:f[4].into(),anchor:f[5].into(),enroll:f[6].into(),receipt:f[7].into(),signature:f[8].into(),head:f[10].into()});
  previous=f[10].into();
 }
 Ok(result)
}
fn field<'a>(s:&'a str,key:&str)->Option<&'a str>{s.trim_end_matches('\n').split('|').find_map(|p|p.strip_prefix(&format!("{key}=")))}
fn verified(bin292:&Path,bin291:&Path,enroll:&Path,who:&str,key:&Path,receipt:&Path,sig:&Path,anchor:&Path,nonce:&str)->Result<(String,String),String>{
 if !safe(who)||!hex64(nonce){return Err("CLAIM_ARGUMENT_INVALID_HOLD".into());}
 let out=Command::new(bin292).arg("verify").arg(enroll).arg(who).arg(key).arg(receipt).arg(sig).arg(anchor).arg(nonce).arg(bin291).output().map_err(|_|"NATIVE292_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("SIGNED_ENROLLMENT_PROOF_REJECTED_HOLD".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"VERIFY_OUTPUT_UTF8_HOLD")?;
 if s.lines().count()!=1||s.len()>2048||!s.starts_with("SAPPHON292|1|verification=PINNED_KEY_SIGNATURE_VALID|")||!s.contains("|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|"){return Err("VERIFY_SCHEMA_HOLD".into());}
 let who2=field(&s,"custodian").ok_or("VERIFY_CUSTODIAN_MISSING_HOLD")?;
 let n2=field(&s,"challenge").ok_or("VERIFY_NONCE_MISSING_HOLD")?;
 let h=field(&s,"anchor_head").ok_or("VERIFY_ANCHOR_MISSING_HOLD")?;
 let e=field(&s,"enrollment_sha256").ok_or("VERIFY_ENROLLMENT_MISSING_HOLD")?;
 if who2!=who||n2!=nonce||!hex64(h)||!hex64(e){return Err("VERIFY_FIELDS_MISMATCH_HOLD".into());}
 Ok((h.into(),e.into()))
}
fn append(dir:&Path,line:&str,first:bool)->Result<(),String>{
 let path=dir.join("receipts.log");
 let mut f=if first{OpenOptions::new().write(true).create_new(true).open(&path).map_err(|_|"LEDGER_CREATE_COLLISION_HOLD")?}
 else{OpenOptions::new().append(true).open(&path).map_err(|_|"LEDGER_APPEND_OPEN_HOLD")?};
 f.write_all(line.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|"LEDGER_SYNC_HOLD")?;
 File::open(dir).and_then(|f|f.sync_all()).map_err(|_|"DIRECTORY_SYNC_HOLD")?;
 Ok(())
}
fn status(existing:&[Row],who:&str,nonce:&str,anchor:&str,enroll:&str,receipt:&str,signature:&str)->Result<&'static str,String>{
 if existing.iter().any(|r|r.receipt==receipt&&r.signature==signature){return Err("DUPLICATE_EXACT_RECEIPT_HOLD".into());}
 if existing.iter().any(|r|r.who==who&&r.nonce==nonce){return Ok("SAME_CUSTODIAN_NONCE_EQUIVOCATION_RETAINED_HOLD");}
 if existing.iter().any(|r|r.nonce==nonce){return Ok("CROSS_CUSTODIAN_NONCE_REUSE_RETAINED_HOLD");}
 if existing.iter().any(|r|r.who==who&&r.enroll!=enroll){return Ok("ENROLLMENT_FORK_RETAINED_HOLD");}
 if existing.iter().any(|r|r.who==who&&r.anchor!=anchor){return Ok("SIGNED_ANCHOR_FORK_RETAINED_HOLD");}
 Ok("SOURCE_OWNED_ACCEPTED_HOLD")
}
fn detached(rows:&[Row])->Result<String,String>{
 let head=rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
 let base=format!("SAPPHON294ANCHOR|1|rows={}|head={head}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|decision=HOLD|watermark=.dlw\n",rows.len());
 Ok(format!("{base}ANCHOR_SHA256|{}\n",digest(base.as_bytes())?))
}
fn verify_anchor(reg:&[Row],p:&Path)->Result<String,String>{
 let b=file(p,2048)?;let s=String::from_utf8(b).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if !s.ends_with('\n')||s.lines().count()!=2{return Err("ANCHOR_SCHEMA_HOLD".into());}
 let actual=detached(reg)?;
 if s!=actual{return Err("DETACHED_READBACK_DIVERGENCE_OR_ROLLBACK_HOLD".into());}
 Ok("EXACT_SOURCE_OWNED_HOLD".into())
}
fn operate(a:&[String])->Result<String,String>{
 if a.len()<3{return Err("USAGE append|audit|capture|readback".into());}
 let dir=Path::new(&a[2]);let _guard=Guard::lock(dir)?;let prior=rows(dir)?;
 match (a[1].as_str(),a.len()){
  ("append",12)=>{
   let (anchor,enroll)=verified(Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),&a[6],Path::new(&a[7]),Path::new(&a[8]),Path::new(&a[9]),Path::new(&a[10]),&a[11])?;
   let receipt=digest(&file(Path::new(&a[8]),2048)?)?;let sig=digest(&file(Path::new(&a[9]),64)?)?;
   let state=status(&prior,&a[6],&a[11],&anchor,&enroll,&receipt,&sig)?;
   if prior.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
   let prev=prior.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
   let line=row_text(prior.len()+1,&a[6],&a[11],&anchor,&enroll,&receipt,&sig,&prev)?;
   append(dir,&line,prior.is_empty())?;
   Ok(format!("SAPPHON294|1|event={state}|rows={}|head={}|source_owned=true|independent_authentication=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()+1,line.trim_end_matches('\n').split('|').last().unwrap_or("NONE")))
  },
  ("audit",3)|("audit",4)=>{
   let head=prior.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
   if a.len()==4&&a[3]!=head{return Err("DETACHED_HIGHWATER_MISMATCH_HOLD".into());}
   let mut nonce_seen=BTreeMap::<String,BTreeSet<String>>::new();
   for r in &prior{nonce_seen.entry(r.nonce.clone()).or_default().insert(r.who.clone());}
   let contradictions=nonce_seen.values().filter(|owners|owners.len()>1).count();
   Ok(format!("SAPPHON294|1|audit=VALID_SOURCE_OWNED|rows={}|head={head}|cross_custodian_nonce_reuse={contradictions}|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()))
  },
  ("capture",4) if a[3]=="stdout"=>Ok(detached(&prior)?.trim_end_matches('\n').into()),
  ("readback",4)=>{
   let state=verify_anchor(&prior,Path::new(&a[3]))?;
   Ok(format!("SAPPHON294|1|readback={state}|rows={}|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()))
  },
  _=>Err("USAGE append <registry> <rust292> <rust291> <enroll> <custodian> <pub> <receipt> <sig> <anchor> <nonce64> | audit <registry> [expected_head] | capture <registry> stdout | readback <registry> <detached_anchor>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn row_has_11_fields(){let s=row_text(1,"a",&"a".repeat(64),&"b".repeat(64),&"c".repeat(64),&"d".repeat(64),&"e".repeat(64),&"0".repeat(64)).unwrap();assert_eq!(s.trim().split('|').count(),11);}
 #[test]fn duplicate_receipt_fail_closed(){let r=Row{seq:1,who:"a".into(),nonce:"a".repeat(64),anchor:"b".repeat(64),enroll:"c".repeat(64),receipt:"d".repeat(64),signature:"e".repeat(64),head:"f".repeat(64)};assert!(status(&[r],"a",&"a".repeat(64),&"b".repeat(64),&"c".repeat(64),&"d".repeat(64),&"e".repeat(64)).is_err());}
 #[test]fn different_custodians_same_nonce(){let r=Row{seq:1,who:"a".into(),nonce:"a".repeat(64),anchor:"b".repeat(64),enroll:"c".repeat(64),receipt:"d".repeat(64),signature:"e".repeat(64),head:"f".repeat(64)};assert_eq!(status(&[r],"b",&"a".repeat(64),&"b".repeat(64),&"c".repeat(64),&"0".repeat(64),&"1".repeat(64)).unwrap(),"CROSS_CUSTODIAN_NONCE_REUSE_RETAINED_HOLD");}
 #[test]fn anchor_hash_changes(){let a=detached(&[]).unwrap();assert!(a.contains("ANCHOR_SHA256|"));}
}
