//! SAPPHON-321: detached two-checkpoint exchange over native SAPPHON-320 and 319.
//! All references are caller-retained, not independently authenticated custody.
//! Neither matching copies nor a verified prefix authorizes recovery. Always HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_INPUT_HOLD")?;
 let out=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !out.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let t=String::from_utf8(out.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(path:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut data=Vec::new();File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(max+1).read_to_end(&mut data).map_err(|_|"FILE_READ_HOLD")?;
 if data.len() as u64>max{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(data)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{let q=format!("{k}=");s.split('|').find_map(|x|x.strip_prefix(&q))}
struct Checkpoint{rows:usize,head:String,challenge:String,bytes_hash:String}
fn checkpoint(path:&Path)->Result<Checkpoint,String>{
 let bytes=read(path,2048)?;
 let t=String::from_utf8(bytes.clone()).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into());}
 let ls:Vec<_>=t.lines().collect();let fields:Vec<_>=ls[0].split('|').collect();
 if fields.len()!=16||fields[0]!="SAPPHON320CP"||fields[1]!="1"||
 fields[7]!="custody=CALLER_RETAINED_UNVERIFIED"||fields[8]!="independent_authentication=UNVERIFIED"||
 fields[9]!="independent_witnesses=0"||fields[10]!="quorum_authority=NONE"||
 fields[11]!="admission=DENY"||fields[12]!="winner=NONE"||
 fields[13]!="recovery_authorized=false"||fields[14]!="decision=HOLD"||fields[15]!="watermark=.dlw"{
  return Err("CHECKPOINT_SCHEMA_HOLD".into());
 }
 let n=field(ls[0],"rows").ok_or("CHECKPOINT_ROWS_MISSING_HOLD")?;
 let rows=n.parse::<usize>().map_err(|_|"CHECKPOINT_ROWS_FORMAT_HOLD")?;
 if rows==0||rows>1024||rows.to_string()!=n{return Err("CHECKPOINT_ROWS_BOUND_HOLD".into());}
 let head=field(ls[0],"head").ok_or("CHECKPOINT_HEAD_HOLD")?;
 let prefix=field(ls[0],"prefix_sha256").ok_or("CHECKPOINT_PREFIX_HOLD")?;
 let last=field(ls[0],"last_receipt_challenge").ok_or("CHECKPOINT_LAST_CHALLENGE_HOLD")?;
 let nonce=field(ls[0],"session_challenge").ok_or("CHECKPOINT_NONCE_HOLD")?;
 if ![head,prefix,last,nonce].iter().all(|x|h64(x)){return Err("CHECKPOINT_HASH_FORMAT_HOLD".into());}
 let seal=ls[1].strip_prefix("CHECKPOINT_SHA256|").ok_or("CHECKPOINT_SEAL_HOLD")?;
 if !h64(seal)||sha(format!("{}\n",ls[0]).as_bytes())?!=seal{return Err("CHECKPOINT_SEAL_MISMATCH_HOLD".into());}
 Ok(Checkpoint{rows,head:head.into(),challenge:nonce.into(),bytes_hash:sha(&bytes)?})
}
fn reference(slot:&str,cp:&Path)->Result<String,String>{
 if !["A","B"].contains(&slot){return Err("REFERENCE_SLOT_INVALID_HOLD".into());}
 let c=checkpoint(cp)?;
 let body=format!("SAPPHON321REF|1|slot={slot}|checkpoint_sha256={}|rows={}|head={}|session_challenge={}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",c.bytes_hash,c.rows,c.head,c.challenge);
 Ok(format!("{body}REFERENCE_SHA256|{}\n",sha(body.as_bytes())?))
}
fn exact_reference(slot:&str,cp:&Path,r:&Path)->Result<Checkpoint,String>{
 let c=checkpoint(cp)?;
 if read(r,2048)?!=reference(slot,cp)?.as_bytes(){return Err(format!("REFERENCE_{slot}_ALTERED_OR_WRONG_SLOT_HOLD"));}
 Ok(c)
}
fn native_check(bin320:&Path,bin319:&Path,archive:&Path,tip:&Path,cp:&Path,challenge:&str)->Result<String,String>{
 let o=Command::new(bin320).arg("verify").arg(cp).arg(bin319).arg(archive).arg(tip).arg(challenge)
  .output().map_err(|_|"NATIVE320_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE320_HISTORICAL_PREFIX_REJECTED_HOLD".into());}
 let t=String::from_utf8(o.stdout).map_err(|_|"NATIVE320_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.starts_with("SAPPHON320|1|verification=")||
 !["|retained_prefix=EXACT_SOURCE_OWNED|","|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|t.contains(x)){
  return Err("NATIVE320_SECURITY_SCHEMA_HOLD".into());
 }
 let status=field(&t,"verification").ok_or("NATIVE320_STATUS_HOLD")?;
 if !["EXACT_FROZEN_RECEIPT_HIGHWATER_HOLD","APPEND_ONLY_RECEIPT_EXTENSION_HOLD"].contains(&status){return Err("NATIVE320_CLASS_HOLD".into());}
 if field(&t,"session_challenge")!=Some(challenge){return Err("NATIVE320_CHALLENGE_BINDING_HOLD".into());}
 Ok(status.into())
}
fn execute(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("reference"),5)=>{
   if a[4]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   Ok(reference(&a[2],Path::new(&a[3]))?.trim_end().into())
  },
  (Some("compare"),10)=>{
   let ca=exact_reference("A",Path::new(&a[6]),Path::new(&a[7]))?;
   let cb=exact_reference("B",Path::new(&a[8]),Path::new(&a[9]))?;
   let qa=native_check(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),&ca.challenge)?;
   let qb=native_check(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[8]),&cb.challenge)?;
   let class=if ca.challenge!=cb.challenge{"CROSS_SESSION_CHALLENGE_DISAGREEMENT_HOLD"}
   else if ca.rows==cb.rows&&ca.head==cb.head{"MATCHED_RECEIPT_CHECKPOINT_ANCESTRY_HOLD"}
   else if ca.rows<cb.rows{"A_ANCESTOR_OF_B_HOLD"}
   else if cb.rows<ca.rows{"B_ANCESTOR_OF_A_HOLD"}
   else{"CONFLICTING_SAME_HEIGHT_HEADS_HOLD"};
   Ok(format!("SAPPHON321|1|classification={class}|checkpoint_a_sha256={}|checkpoint_b_sha256={}|rows_a={}|rows_b={}|head_a={}|head_b={}|challenge_a={}|challenge_b={}|verification_a={qa}|verification_b={qb}|retained_copies=2|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
 ca.bytes_hash,cb.bytes_hash,ca.rows,cb.rows,ca.head,cb.head,ca.challenge,cb.challenge))
  },
  _=>Err("USAGE reference <A|B> <checkpoint320> stdout | compare <rust320> <rust319> <archive319> <current_tip319> <checkpointA> <referenceA> <checkpointB> <referenceB>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match execute(&a){Ok(t)=>println!("{t}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_known(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn strict_slots(){assert!(reference("C",Path::new("nonexistent")).is_err());}
 #[test]fn hash_shape(){assert!(h64(&"a".repeat(64)));assert!(!h64("a"));}
}
