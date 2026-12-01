//! SAPPHON-331: two detached SAPPHON-330 checkpoints over one audited SAPPHON-329 history.
//! Comparing two caller-held references does not produce independent witnesses. HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|x|x.is_ascii_hexdigit()&&!x.is_ascii_uppercase())}
fn digest(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(b).map_err(|_|"SHA_INPUT_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let v=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(v){return Err("SHA_FORMAT_HOLD".into());}Ok(v.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_RACE_HOLD".into());}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{
 let mark=format!("{k}=");s.trim_end_matches('\n').split('|').find_map(|x|x.strip_prefix(&mark))
}
struct Cp{rows:usize,head:String,prefix:String,first:String,last:String,nonce:String,digest:String}
fn cp(p:&Path)->Result<Cp,String>{
 let b=read(p,2048)?;let t=String::from_utf8(b.clone()).map_err(|_|"CP_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("CP_LINES_HOLD".into());}
 let lines:Vec<_>=t.lines().collect();let f:Vec<_>=lines[0].split('|').collect();
 if f.len()!=17||f[0]!="SAPPHON330CHECKPOINT"||f[1]!="1"||
 f[8]!="custody=CALLER_RETAINED_UNVERIFIED"||f[9]!="independent_authentication=UNVERIFIED"||
 f[10]!="independent_witnesses=0"||f[11]!="quorum_authority=NONE"||
 f[12]!="admission=DENY"||f[13]!="winner=NONE"||
 f[14]!="recovery_authorized=false"||f[15]!="decision=HOLD"||f[16]!="watermark=.dlw"{
  return Err("CP_SCHEMA_HOLD".into());
 }
 let r=field(lines[0],"rows").ok_or("CP_ROWS_HOLD")?;
 let rows=r.parse::<usize>().map_err(|_|"CP_COUNT_HOLD")?;
 if rows==0||rows>1024||rows.to_string()!=r{return Err("CP_BOUND_HOLD".into());}
 let val=|key:&str|->Result<String,String>{
  let v=field(lines[0],key).ok_or("CP_FIELD_MISSING_HOLD")?;
  if !hex(v){return Err("CP_FIELD_DIGEST_HOLD".into());}Ok(v.into())
 };
 let seal=lines[1].strip_prefix("CHECKPOINT_SHA256|").ok_or("CP_SEAL_HOLD")?;
 if !hex(seal)||digest(format!("{}\n",lines[0]).as_bytes())?!=seal{return Err("CP_SEAL_MISMATCH_HOLD".into());}
 Ok(Cp{rows,head:val("head")?,prefix:val("prefix_sha256")?,first:val("first_dual_checkpoint_sha256")?,
  last:val("last_consumed_challenge")?,nonce:val("session_challenge")?,digest:digest(&b)?})
}
fn reference(slot:&str,p:&Path)->Result<String,String>{
 if !["A","B"].contains(&slot){return Err("SLOT_INVALID_HOLD".into());}
 let c=cp(p)?;
 let body=format!("SAPPHON331REFERENCE|1|slot={slot}|checkpoint_sha256={}|rows={}|head={}|session_challenge={}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",c.digest,c.rows,c.head,c.nonce);
 Ok(format!("{body}REFERENCE_SHA256|{}\n",digest(body.as_bytes())?))
}
fn native(bin330:&Path,bin329:&Path,registry:&Path,tip:&Path,checkpoint:&Path,nonce:&str)->Result<String,String>{
 let result=Command::new(bin330).arg("verify").arg(checkpoint).arg(bin329).arg(registry).arg(tip).arg(nonce)
  .output().map_err(|_|"NATIVE330_UNAVAILABLE_HOLD")?;
 if !result.status.success(){return Err("NATIVE330_FROZEN_PREFIX_REJECTED_HOLD".into());}
 let t=String::from_utf8(result.stdout).map_err(|_|"NATIVE330_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.starts_with("SAPPHON330|1|verification=")||
 !["|historical_prefix=EXACT_SOURCE_OWNED|","|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|t.contains(x)){
  return Err("NATIVE330_SECURITY_HOLD".into());
 }
 let status=field(&t,"verification").ok_or("NATIVE330_STATUS_HOLD")?;
 if !["EXACT_SIGNED_CHALLENGE_HISTORY_HOLD","APPEND_ONLY_SIGNED_CHALLENGE_EXTENSION_HOLD"].contains(&status){
  return Err("NATIVE330_CLASS_HOLD".into());
 }
 Ok(status.into())
}
fn compare(a:&[String])->Result<String,String>{
 // compare bin330 bin329 registry329 currenttip cpA refA cpB refB
 let cpa=Path::new(&a[6]);let cpb=Path::new(&a[8]);
 let ca=cp(cpa)?;let cb=cp(cpb)?;
 if read(Path::new(&a[7]),2048)?!=reference("A",cpa)?.as_bytes(){return Err("REFERENCE_A_SUBSTITUTED_HOLD".into());}
 if read(Path::new(&a[9]),2048)?!=reference("B",cpb)?.as_bytes(){return Err("REFERENCE_B_SUBSTITUTED_HOLD".into());}
 let va=native(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),cpa,&ca.nonce)?;
 let vb=native(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),cpb,&cb.nonce)?;
 if ca.first!=cb.first{return Err("FIRST_DUAL_ANCESTRY_DIVERGED_HOLD".into());}
 let relation=if ca.rows==cb.rows{
  if ca.prefix!=cb.prefix||ca.head!=cb.head||ca.last!=cb.last{return Err("EQUAL_HEIGHT_SIGNED_HISTORY_FORK_HOLD".into());}
  "MATCHED_FROZEN_SIGNED_HISTORY_HOLD"
 }else if ca.rows<cb.rows{"A_ANCESTOR_OF_B_HOLD"}else{"B_ANCESTOR_OF_A_HOLD"};
 // Both native-verified prefix checkpoints point into the identical current full ledger.
 // Native 330 binds exact rows, so count order establishes ancestry.
 let session=if ca.nonce==cb.nonce{"SHARED_SESSION"}else{"DISTINCT_SESSIONS_NO_INDEPENDENCE"};
 Ok(format!("SAPPHON331|1|classification={relation}|session_relation={session}|rows_a={}|rows_b={}|checkpoint_a_sha256={}|checkpoint_b_sha256={}|verification_a={va}|verification_b={vb}|caller_retained_references=2|independently_authenticated_references=0|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
  ca.rows,cb.rows,ca.digest,cb.digest))
}
fn run(a:&[String])->Result<String,String>{
 match(a.get(1).map(String::as_str),a.len()){
  (Some("reference"),5) if a[4]=="stdout"=>Ok(reference(&a[2],Path::new(&a[3]))?.trim_end().into()),
  (Some("compare"),10)=>compare(a),
  _=>Err("USAGE reference <A|B> <checkpoint330> stdout | compare <rust330> <rust329> <registry329> <currenttip329> <checkpointA> <referenceA> <checkpointB> <referenceB>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn vector(){assert_eq!(digest(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn shape(){assert!(hex(&"a".repeat(64)));assert!(!hex("hi"));}
}
