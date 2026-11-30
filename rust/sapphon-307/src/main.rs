//! SAPPHON-307 — persistent pairwise signed-receipt evidence and detached highwater.
//! Native SAPPHON-306 comparison is REQUIRED before recording a new pair.
//! Valid local signing keys do not grant independent quorum or recovery.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{Command,Stdio,exit}};
unsafe extern "C"{fn flock(fd:i32,operation:i32)->i32;}
struct Guard(File);
impl Guard{
 fn acquire(dir:&Path)->Result<Self,String>{
  if !dir.is_dir(){return Err("ARCHIVE_DIRECTORY_MISSING_HOLD".into());}
  let p=dir.join("custody.lock");
  if p.symlink_metadata().is_ok_and(|m|m.file_type().is_symlink()){return Err("LOCK_SYMLINK_HOLD".into());}
  let f=OpenOptions::new().read(true).write(true).create(true).open(&p).map_err(|_|"LOCK_OPEN_HOLD")?;
  if unsafe{flock(f.as_raw_fd(),2)}!=0{return Err("LOCK_ACQUIRE_HOLD".into());}Ok(Self(f))
 }
}
impl Drop for Guard{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_SIZE_TYPE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_RACE_HOLD".into());}Ok(b)
}
#[derive(Clone)]
struct Row{challenge:String,pair:String,head:String}
fn row(seq:usize,nonce:&str,pair:&str,checkpoint_a:&str,checkpoint_b:&str,receipt_a:&str,receipt_b:&str,sig_a:&str,sig_b:&str,key_a:&str,key_b:&str,prev:&str)->Result<String,String>{
 if ![nonce,pair,checkpoint_a,checkpoint_b,receipt_a,receipt_b,sig_a,sig_b,key_a,key_b,prev].iter().all(|x|hex(x)){
  return Err("ROW_DIGEST_FORMAT_HOLD".into());
 }
 let body=format!("SAPPHON307|1|{seq}|{nonce}|{pair}|{checkpoint_a}|{checkpoint_b}|{receipt_a}|{receipt_b}|{sig_a}|{sig_b}|{key_a}|{key_b}|{prev}");
 Ok(format!("{body}|{}\n",sha(body.as_bytes())?))
}
fn rows(dir:&Path)->Result<Vec<Row>,String>{
 let p=dir.join("custody-pairs.log");
 if !p.exists(){return Ok(vec![]);}
 let data=read(&p,1048576)?;
 if data.is_empty()||!data.ends_with(b"\n"){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let text=String::from_utf8(data).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let mut out:Vec<Row>=Vec::new();let mut prev="0".repeat(64);
 for line in text.lines(){
  if out.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
  let f:Vec<_>=line.split('|').collect();
  if f.len()!=15||f[0]!="SAPPHON307"||f[1]!="1"||
   f[2].parse::<usize>().ok()!=Some(out.len()+1)||f[2]!=(out.len()+1).to_string()||
   !f[3..].iter().all(|v|hex(v))||f[13]!=prev||
   sha(f[..14].join("|").as_bytes())?!=f[14]{
   return Err("LEDGER_CHAIN_OR_SCHEMA_HOLD".into());
  }
  out.push(Row{challenge:f[3].into(),pair:f[4].into(),head:f[14].into()});
  prev=f[14].into();
 }
 Ok(out)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{
 let pref=format!("{k}=");s.trim().split('|').find_map(|x|x.strip_prefix(&pref))
}
fn attested_pair(args:&[String])->Result<(String,String,[String;8]),String>{
 // args: 306 305 304 registry tip cpA recA sigA keyA cpB recB sigB keyB nonce
 let o=Command::new(&args[0]).arg("compare").args(&args[1..]).output().map_err(|_|"NATIVE306_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE306_PAIR_REJECTED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"NATIVE306_UTF8_HOLD")?;
 if s.lines().count()!=1||s.len()>4096||!s.starts_with("SAPPHON306|1|")||
 !["|signed_receipts=VALID_TWO_SOURCE_OWNED|","|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|s.contains(v)){
  return Err("NATIVE306_UNTRUSTED_HOLD".into());
 }
 let kind=field(&s,"classification").ok_or("PAIR_CLASS_MISSING_HOLD")?;
 if !["DISTINCT_VALID_CHECKPOINT_LINEAGES_HOLD","SHARED_SIGNING_KEY_NO_INDEPENDENCE_HOLD","SAME_CONTROLLER_LABEL_NO_INDEPENDENCE_HOLD","MATCHED_CROSS_CONTROLLER_CLAIMS_UNVERIFIED_HOLD"].contains(&kind){
  return Err("NATIVE306_CLASS_INVALID_HOLD".into());
 }
 let nonce=field(&s,"challenge").ok_or("PAIR_NONCE_MISSING_HOLD")?;
 if !hex(nonce)||nonce!=args[13]{return Err("PAIR_NONCE_BINDING_HOLD".into());}
 // args indexes 4=tip, 5=cpA,6=recA,7=sigA,8=keyA,9=cpB,10=recB,11=sigB,12=keyB,13=nonce
 let offsets=[5,9,6,10,7,11,8,12];
 let mut values=Vec::new();
 for n in offsets {
  let limit=if [5,9,6,10].contains(&n){2048}else if [7,11].contains(&n){64}else{8192};
  let bytes=read(Path::new(&args[n]),limit)?;
  if [7,11].contains(&n)&&bytes.len()!=64{return Err("SIGNATURE_SIZE_HOLD".into());}
  values.push(sha(&bytes)?);
 }
 let fingerprints:[String;8]=values.try_into().map_err(|_|"PAIR_FINGERPRINT_COUNT_HOLD")?;
 let pair=sha(s.as_bytes())?;
 Ok((nonce.into(),pair,fingerprints))
}
fn anchor(rows:&[Row])->Result<String,String>{
 let head=rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
 let body=format!("SAPPHON307ANCHOR|1|rows={}|head={head}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|decision=HOLD|watermark=.dlw\n",rows.len());
 Ok(format!("{body}ANCHOR_SHA256|{}\n",sha(body.as_bytes())?))
}
fn append(dir:&Path,prior:&[Row],line:&str)->Result<(),String>{
 let p=dir.join("custody-pairs.log");
 let mut f=if prior.is_empty(){OpenOptions::new().create_new(true).write(true).open(&p).map_err(|_|"LEDGER_CREATE_COLLISION_HOLD")?}
 else{OpenOptions::new().append(true).open(&p).map_err(|_|"LEDGER_OPEN_HOLD")?};
 f.write_all(line.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|"LEDGER_SYNC_HOLD")?;
 File::open(dir).and_then(|d|d.sync_all()).map_err(|_|"DIR_SYNC_HOLD")?;
 Ok(())
}
fn operate(a:&[String])->Result<String,String>{
 if a.len()<3{return Err("USAGE append|audit|capture|readback".into());}
 let d=Path::new(&a[2]);let _guard=Guard::acquire(d)?;let prior=rows(d)?;
 let head=prior.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
 match (a[1].as_str(),a.len()){
  ("append",17)=>{
   let (nonce,pair,f)=attested_pair(&a[3..17])?;
   if prior.iter().any(|r|r.pair==pair){return Err("EXACT_SIGNED_PAIR_REPLAY_HOLD".into());}
   if prior.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
   let observation=if prior.iter().any(|r|r.challenge==nonce){"CONTRADICTORY_CHALLENGE_PAIR_RETAINED_HOLD"}else{"SIGNED_PAIR_RETAINED_SOURCE_OWNED_HOLD"};
   let newrow=row(prior.len()+1,&nonce,&pair,&f[0],&f[1],&f[2],&f[3],&f[4],&f[5],&f[6],&f[7],&head)?;
   append(d,&prior,&newrow)?;
   Ok(format!("SAPPHON307|1|record={observation}|rows={}|head={}|challenge={nonce}|pair_sha256={pair}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()+1,newrow.trim().split('|').last().unwrap_or("NONE")))
  },
  ("audit",3)|("audit",4)=>{
   if a.len()==4&&a[3]!=head{return Err("EXPECTED_HIGHWATER_MISMATCH_HOLD".into());}
   let repeated=prior.iter().enumerate().filter(|(i,r)|prior[..*i].iter().any(|x|x.challenge==r.challenge)).count();
   Ok(format!("SAPPHON307|1|audit=VALID_SOURCE_OWNED|rows={}|repeated_challenge_observations={repeated}|head={head}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()))
  },
  ("capture",4) if a[3]=="stdout"=>Ok(anchor(&prior)?.trim_end_matches('\n').into()),
  ("readback",4)=>{
   if read(Path::new(&a[3]),2048)?!=anchor(&prior)?.as_bytes(){return Err("DETACHED_HIGHWATER_MISMATCH_HOLD".into());}
   Ok(format!("SAPPHON307|1|readback=EXACT_SOURCE_OWNED|rows={}|head={head}|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",prior.len()))
  },
  _=>Err("USAGE append <archive> <rust306> <rust305> <rust304> <registry> <tip> <cpA> <receiptA> <sigA> <pubA> <cpB> <receiptB> <sigB> <pubB> <nonce64> | audit <archive> [expected_head] | capture <archive> stdout | readback <archive> <detached_anchor>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(t)=>println!("{t}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_known(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn row_fields(){assert_eq!(row(1,&"a".repeat(64),&"b".repeat(64),&"c".repeat(64),&"d".repeat(64),&"e".repeat(64),&"f".repeat(64),&"1".repeat(64),&"2".repeat(64),&"3".repeat(64),&"4".repeat(64),&"0".repeat(64)).unwrap().trim().split('|').count(),15);}
 #[test]fn malformed_nonce(){assert!(!hex("bad"));}
}
