//! SAPPHON-309 — cross-session receipt checkpoint comparison against caller-held refs.
//! Two locally held references do NOT establish independent custody. HOLD only.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn digest(b:&[u8])->Result<String,String>{
 let mut proc=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 proc.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let output=proc.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !output.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let stdout=String::from_utf8(output.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=stdout.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.to_owned())
}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let meta=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !meta.is_file()||meta.file_type().is_symlink()||meta.len()>cap{return Err("FILE_TYPE_OR_SIZE_HOLD".into());}
 let mut b=Vec::new();
 File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(b)
}
fn field<'a>(s:&'a str,key:&str)->Option<&'a str>{
 let t=format!("{key}=");
 s.trim_end_matches('\n').split('|').find_map(|p|p.strip_prefix(&t))
}
fn reference_body(slot:&str,cp:&Path)->Result<String,String>{
 if slot!="A"&&slot!="B"{return Err("REFERENCE_SLOT_HOLD".into());}
 let h=digest(&read(cp,2048)?)?;
 Ok(format!("SAPPHON309REF|1|slot={slot}|checkpoint_sha256={h}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n"))
}
fn reference(slot:&str,cp:&Path)->Result<String,String>{
 let body=reference_body(slot,cp)?;
 Ok(format!("{body}REF_SHA256|{}\n",digest(body.as_bytes())?))
}
fn check_ref(slot:&str,cp:&Path,ref_path:&Path)->Result<String,String>{
 let actual=read(ref_path,2048)?;
 if actual!=reference(slot,cp)?.as_bytes(){return Err("DETACHED_REFERENCE_MISMATCH_HOLD".into());}
 digest(&actual)
}
#[derive(Clone)]
struct Observation{challenge:String,rows:usize,head:String,checkpoint_digest:String,kind:String}
fn checkpoint_fields(cp:&Path)->Result<Observation,String>{
 let s=String::from_utf8(read(cp,2048)?).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if s.lines().count()!=2||!s.ends_with('\n'){return Err("CHECKPOINT_LINES_HOLD".into());}
 let x=s.lines().next().ok_or("CHECKPOINT_EMPTY_HOLD")?;
 if !x.starts_with("SAPPHON308CP|1|")||
 !["|custody=CALLER_RETAINED_UNVERIFIED|","|independent_authentication=UNVERIFIED|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|","|watermark=.dlw"].iter().all(|v|x.contains(v)){
  return Err("CHECKPOINT_UNTRUSTED_SCHEMA_HOLD".into());
 }
 let n=field(x,"rows").ok_or("CHECKPOINT_ROWS_HOLD")?.parse::<usize>().map_err(|_|"CHECKPOINT_ROWS_INVALID_HOLD")?;
 let head=field(x,"head").ok_or("CHECKPOINT_HEAD_HOLD")?;
 let nonce=field(x,"challenge").ok_or("CHECKPOINT_CHALLENGE_HOLD")?;
 if n==0||n>1024||!h64(head)||!h64(nonce){return Err("CHECKPOINT_VALUES_HOLD".into());}
 let embedded=s.lines().nth(1).and_then(|v|v.strip_prefix("CHECKPOINT_SHA256|")).ok_or("CHECKPOINT_EMBEDDED_DIGEST_HOLD")?;
 if !h64(embedded){return Err("CHECKPOINT_EMBEDDED_DIGEST_FORMAT_HOLD".into());}
 Ok(Observation{challenge:nonce.into(),rows:n,head:head.into(),checkpoint_digest:embedded.into(),kind:String::new()})
}
fn verify308(bin308:&Path,bin307:&Path,archive:&Path,tip:&Path,cp:&Path)->Result<Observation,String>{
 let mut obs=checkpoint_fields(cp)?;
 let output=Command::new(bin308).arg("verify").arg(cp).arg(bin307).arg(archive).arg(tip).arg(&obs.challenge)
  .output().map_err(|_|"NATIVE308_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("NATIVE308_ANCESTRY_OR_TIP_REJECTED_HOLD".into());}
 let s=String::from_utf8(output.stdout).map_err(|_|"NATIVE308_UTF8_HOLD")?;
 if s.lines().count()!=1||!s.starts_with("SAPPHON308|1|verification=")||
 !["|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|s.contains(x)){
  return Err("NATIVE308_UNTRUSTED_HOLD".into());
 }
 let kind=field(&s,"verification").ok_or("NATIVE308_CLASS_MISSING_HOLD")?;
 if !["EXACT_SOURCE_OWNED_PREFIX_HOLD","APPEND_ONLY_EXTENSION_HOLD"].contains(&kind){return Err("NATIVE308_CLASS_INVALID_HOLD".into());}
 if field(&s,"checkpoint_sha256")!=Some(obs.checkpoint_digest.as_str())||
 field(&s,"checkpoint_rows")!=Some(obs.rows.to_string().as_str())||
 field(&s,"checkpoint_head")!=Some(obs.head.as_str())||
 field(&s,"challenge")!=Some(obs.challenge.as_str()){
  return Err("NATIVE308_EVIDENCE_BINDING_HOLD".into());
 }
 obs.kind=kind.into();Ok(obs)
}
fn compare(a:&Observation,b:&Observation)->&'static str{
 if a.challenge!=b.challenge{"CROSS_SESSION_CHALLENGE_MISMATCH_HOLD"}
 else if a.rows==b.rows&&a.head==b.head{"MATCHED_CHECKPOINT_ANCESTRY_HOLD"}
 else if a.rows<b.rows{"A_ANCESTOR_OF_B_HOLD"}
 else if b.rows<a.rows{"B_ANCESTOR_OF_A_HOLD"}
 else{"SAME_HEIGHT_CONFLICTING_CHECKPOINTS_HOLD"}
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("reference"),5)=>{
   if a[4]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   Ok(reference(&a[2],Path::new(&a[3]))?.trim_end_matches('\n').into())
  },
  (Some("compare"),10)=>{
   // compare <rust308> <rust307> <archive> <tip> <cpA> <refA> <cpB> <refB>
   let a_ref=check_ref("A",Path::new(&a[6]),Path::new(&a[7]))?;
   let b_ref=check_ref("B",Path::new(&a[8]),Path::new(&a[9]))?;
   let first=verify308(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]))?;
   let second=verify308(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[8]))?;
   // Native 308 independently checked BOTH pinned prefixes against one audited tip.
   if first.rows==second.rows&&first.head!=second.head{
    return Err("CONFLICTING_SAME_HEIGHT_ANCESTRY_HOLD".into());
   }
   let kind=compare(&first,&second);
   Ok(format!("SAPPHON309|1|classification={kind}|rows_a={}|rows_b={}|head_a={}|head_b={}|challenge_a={}|challenge_b={}|lineage_a={}|lineage_b={}|reference_a_sha256={a_ref}|reference_b_sha256={b_ref}|both_references=EXACT_CALLER_RETAINED|both_checkpoint_ancestries=VALID_SOURCE_OWNED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",first.rows,second.rows,first.head,second.head,first.challenge,second.challenge,first.kind,second.kind))
  },
  _=>Err("USAGE reference <A|B> <checkpoint> stdout | compare <rust308> <rust307> <archive> <tip> <cpA> <refA> <cpB> <refB>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]
mod tests{
 use super::*;
 fn obs(n:usize,nonce:&str)->Observation{Observation{challenge:nonce.into(),rows:n,head:"a".repeat(64),checkpoint_digest:"b".repeat(64),kind:"APPEND_ONLY_EXTENSION_HOLD".into()}}
 #[test]fn hash_vector(){assert_eq!(digest(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn challenge_divergence(){assert_eq!(compare(&obs(1,"a"),&obs(2,"b")),"CROSS_SESSION_CHALLENGE_MISMATCH_HOLD");}
 #[test]fn ancestry(){assert_eq!(compare(&obs(1,"a"),&obs(2,"a")),"A_ANCESTOR_OF_B_HOLD");}
 #[test]fn no_custody_claim(){assert!(reference_body("A",Path::new("/missing")).is_err());}
}
