//! SAPPHON-298 persistent signed challenge evidence. Local source-owned archive only.
//! Valid signatures do not authenticate external witness identity. Recovery ALWAYS HOLD.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{Command,Stdio,exit}};
unsafe extern "C"{fn flock(fd:i32,operation:i32)->i32;}
struct Guard(File);
impl Guard{
 fn take(dir:&Path)->Result<Self,String>{
  if !dir.is_dir(){return Err("REGISTRY_DIRECTORY_MISSING_HOLD".into());}
  let path=dir.join("signed-challenges.lock");
  if path.symlink_metadata().is_ok_and(|m|m.file_type().is_symlink()){return Err("LOCK_SYMLINK_HOLD".into());}
  let f=OpenOptions::new().read(true).write(true).create(true).open(path).map_err(|_|"LOCK_OPEN_HOLD")?;
  if unsafe{flock(f.as_raw_fd(),2)}!=0{return Err("LOCK_ACQUIRE_HOLD".into());}
  Ok(Self(f))
 }
}
impl Drop for Guard{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn identity(s:&str)->bool{!s.is_empty()&&s.len()<=40&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn sha(data:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("HASH_STDIN_HOLD")?.write_all(data).map_err(|_|"HASH_WRITE_HOLD")?;
 let out=p.wait_with_output().map_err(|_|"HASH_WAIT_HOLD")?;
 if !out.status.success(){return Err("HASH_FAILURE_HOLD".into());}
 let t=String::from_utf8(out.stdout).map_err(|_|"HASH_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("HASH_EMPTY_HOLD")?;
 if !h64(h){return Err("HASH_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(path:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err("FILE_TYPE_OR_SIZE_HOLD".into());}
 let mut b=Vec::new();
 File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(max+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>max{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(b)
}
#[derive(Clone)]
struct Row{custodian:String,nonce:String,proof:String,receipt:String,signature:String,pin:String,head:String}
fn row_text(seq:usize,custodian:&str,nonce:&str,proof:&str,receipt:&str,signature:&str,pin:&str,prev:&str)->Result<String,String>{
 let body=format!("SAPPHON298|1|{seq}|{custodian}|{nonce}|{proof}|{receipt}|{signature}|{pin}|{prev}");
 Ok(format!("{body}|{}\n",sha(body.as_bytes())?))
}
fn rows(dir:&Path)->Result<Vec<Row>,String>{
 let path=dir.join("signed-challenges.log");
 if !path.exists(){return Ok(vec![]);}
 let b=read(&path,1048576)?;
 if b.is_empty()||b.last()!=Some(&b'\n'){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let s=String::from_utf8(b).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let mut result=vec![];let mut prev="0".repeat(64);
 for line in s.lines(){
  if result.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
  let f:Vec<_>=line.split('|').collect();
  if f.len()!=11||f[0]!="SAPPHON298"||f[1]!="1"{return Err("LEDGER_SCHEMA_HOLD".into());}
  let seq=f[2].parse::<usize>().map_err(|_|"LEDGER_SEQUENCE_HOLD")?;
  if seq!=result.len()+1||f[2]!=seq.to_string()||!identity(f[3])||!f[4..].iter().all(|x|h64(x)){return Err("LEDGER_FIELDS_HOLD".into());}
  if f[9]!=prev||sha(f[..10].join("|").as_bytes())?!=f[10]{return Err("LEDGER_HASH_ANCESTRY_HOLD".into());}
  result.push(Row{custodian:f[3].into(),nonce:f[4].into(),proof:f[5].into(),receipt:f[6].into(),signature:f[7].into(),pin:f[8].into(),head:f[10].into()});
  prev=f[10].into();
 }
 Ok(result)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{
 let tag=format!("{k}=");s.trim().split('|').find_map(|x|x.strip_prefix(&tag))
}
fn qualify(args:&[String])->Result<(String,String,String,String,String,String),String>{
 // rust297 receipt signature proof checkpoint rust296 rust294 archive anchor inclusion_nonce enrollment custodian key custody_nonce
 let (bin,rec,sig,proof,cp,bin296,bin294,archive,anchor,inc,enroll,who,key,nonce)=(
 &args[0],&args[1],&args[2],&args[3],&args[4],&args[5],&args[6],&args[7],&args[8],&args[9],&args[10],&args[11],&args[12],&args[13]);
 if !identity(who)||!h64(nonce)||!h64(inc){return Err("CLAIM_ARGUMENTS_HOLD".into());}
 let out=Command::new(bin).arg("verify").args([rec,sig,proof,cp,bin296,bin294,archive,anchor,inc,enroll,who,key,nonce]).output().map_err(|_|"RUST297_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("SIGNED_CHALLENGE_REJECTED_HOLD".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"RUST297_OUTPUT_UTF8_HOLD")?;
 if s.lines().count()!=1||s.len()>2048||!s.starts_with("SAPPHON297|1|signature=VALID_ED25519|")||
  !s.contains("|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|"){return Err("RUST297_RESULT_UNTRUSTED_HOLD".into());}
 if field(&s,"custodian")!=Some(who.as_str())||field(&s,"challenge")!=Some(nonce.as_str()){return Err("RUST297_BINDING_MISMATCH_HOLD".into());}
 let proof_digest=field(&s,"proof_sha256").ok_or("RUST297_PROOF_DIGEST_MISSING")?;
 if !h64(proof_digest)||proof_digest!=sha(&read(Path::new(proof),4096)?)?{return Err("RUST297_PROOF_DIGEST_MISMATCH_HOLD".into());}
 let enrollment=read(Path::new(enroll),2048)?;
 let key=read(Path::new(key),8192)?;
 let receipt=sha(&read(Path::new(rec),2048)?)?;
 let signature=sha(&read(Path::new(sig),64)?)?;
 let pin=sha(&enrollment)?;
 let _key_digest=sha(&key)?;
 Ok((who.into(),nonce.into(),proof_digest.into(),receipt,signature,pin))
}
fn classify(previous:&[Row],who:&str,nonce:&str,proof:&str,receipt:&str,signature:&str,pin:&str)->Result<&'static str,String>{
 if previous.iter().any(|r|r.receipt==receipt&&r.signature==signature){return Err("EXACT_DUPLICATE_SIGNED_CHALLENGE_HOLD".into());}
 if previous.iter().any(|r|r.custodian==who&&r.nonce==nonce){return Ok("SAME_CUSTODIAN_CHALLENGE_EQUIVOCATION_RETAINED_HOLD");}
 if previous.iter().any(|r|r.nonce==nonce){return Ok("CROSS_CUSTODIAN_CHALLENGE_REPLAY_RETAINED_HOLD");}
 if previous.iter().any(|r|r.custodian==who&&r.pin!=pin){return Ok("ENROLLMENT_IDENTITY_FORK_RETAINED_HOLD");}
 if previous.iter().any(|r|r.custodian==who&&r.proof!=proof){return Ok("SIGNED_PROOF_FORK_RETAINED_HOLD");}
 Ok("SOURCE_OWNED_RECORD_HOLD")
}
fn append(dir:&Path,line:&str,first:bool)->Result<(),String>{
 let path=dir.join("signed-challenges.log");
 let mut f=if first{OpenOptions::new().write(true).create_new(true).open(path).map_err(|_|"LEDGER_EXISTS_HOLD")?}
 else{OpenOptions::new().append(true).open(path).map_err(|_|"LEDGER_OPEN_HOLD")?};
 f.write_all(line.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|"LEDGER_SYNC_HOLD")?;
 File::open(dir).and_then(|f|f.sync_all()).map_err(|_|"DIRECTORY_SYNC_HOLD")?;
 Ok(())
}
fn anchor(rows:&[Row])->Result<String,String>{
 let head=rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
 let body=format!("SAPPHON298ANCHOR|1|rows={}|head={head}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|decision=HOLD|watermark=.dlw\n",rows.len());
 Ok(format!("{body}ANCHOR_SHA256|{}\n",sha(body.as_bytes())?))
}
fn operate(a:&[String])->Result<String,String>{
 if a.len()<3{return Err("USAGE append|audit|capture|readback <archive> ...".into());}
 let dir=Path::new(&a[2]);let _guard=Guard::take(dir)?;let prior=rows(dir)?;
 match (a[1].as_str(),a.len()){
  ("append",17)=>{
   let (who,nonce,proof,receipt,signature,pin)=qualify(&a[3..17])?;
   let status=classify(&prior,&who,&nonce,&proof,&receipt,&signature,&pin)?;
   if prior.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
   let prev=prior.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
   let text=row_text(prior.len()+1,&who,&nonce,&proof,&receipt,&signature,&pin,&prev)?;
   append(dir,&text,prior.is_empty())?;
   Ok(format!("SAPPHON298|1|record={status}|rows={}|head={}|source_owned=true|independent_authentication=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()+1,text.trim_end().split('|').last().unwrap_or("NONE")))
  },
  ("audit",3)|("audit",4)=>{
   let head=prior.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
   if a.len()==4&&a[3]!=head{return Err("HIGHWATER_MISMATCH_OR_ROLLBACK_HOLD".into());}
   let replay=prior.iter().enumerate().filter(|(i,r)|prior[..*i].iter().any(|x|x.nonce==r.nonce)).count();
   Ok(format!("SAPPHON298|1|audit=VALID_SOURCE_OWNED|rows={}|head={head}|repeated_nonce_observations={replay}|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()))
  },
  ("capture",4) if a[3]=="stdout"=>Ok(anchor(&prior)?.trim_end_matches('\n').into()),
  ("readback",4)=>{
   let expected=anchor(&prior)?;
   if read(Path::new(&a[3]),2048)?!=expected.as_bytes(){return Err("DETACHED_ANCHOR_MISMATCH_OR_ROLLBACK_HOLD".into());}
   Ok(format!("SAPPHON298|1|readback=EXACT_SOURCE_OWNED|rows={}|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()))
  },
  _=>Err("USAGE append <archive> <rust297> <receipt> <sig> <proof> <checkpoint> <rust296> <rust294> <registry> <anchor> <inclusionNonce> <enrollment> <custodian> <pubkey> <custodyNonce> | audit <archive> [head] | capture <archive> stdout | readback <archive> <anchor>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn row_chain_fields(){assert_eq!(row_text(1,"A",&"a".repeat(64),&"b".repeat(64),&"c".repeat(64),&"d".repeat(64),&"e".repeat(64),&"0".repeat(64)).unwrap().trim().split('|').count(),11);}
 #[test]fn exact_replay_rejected(){let row=Row{custodian:"A".into(),nonce:"a".repeat(64),proof:"b".repeat(64),receipt:"c".repeat(64),signature:"d".repeat(64),pin:"e".repeat(64),head:"f".repeat(64)};assert!(classify(&[row],"A",&"a".repeat(64),&"b".repeat(64),&"c".repeat(64),&"d".repeat(64),&"e".repeat(64)).is_err());}
 #[test]fn bounded_identity(){assert!(!identity("../evil"));}
}
