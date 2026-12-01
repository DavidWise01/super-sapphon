//! SAPPHON-356 — pinned-root custodian delegation and signed retrieval evidence.
//! File-backed qualification is source-owned, not independently controlled custody.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(x:&str)->bool{x.len()==64&&x.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(bytes).map_err(|_|"SHA_WRITE_HOLD")?;
 let out=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !out.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let text=String::from_utf8(out.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let value=text.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(value){return Err("SHA_FORMAT_HOLD".into())}Ok(value.to_owned())
}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"EVIDENCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("EVIDENCE_TYPE_HOLD".into())}
 let mut b=vec![];File::open(path).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("EVIDENCE_CAP_HOLD".into())}Ok(b)
}
fn signed(doc:&Path,sig:&Path,key:&Path,pin:&str)->Result<Vec<u8>,String>{
 if !h64(pin){return Err("KEY_PIN_INVALID_HOLD".into())}
 let kb=read(key,4096)?;if hash(&kb)?!=pin{return Err("KEY_SUBSTITUTION_HOLD".into())}
 let sb=read(sig,128)?;if sb.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into())}
 let db=read(doc,2048)?;
 let out=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key)
  .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("ED25519_SIGNATURE_REJECTED_HOLD".into())}
 if kb!=read(key,4096)?||sb!=read(sig,128)?||db!=read(doc,2048)?{return Err("EVIDENCE_CHANGED_HOLD".into())}
 Ok(db)
}
fn field<'a>(l:&'a str,k:&str)->Option<&'a str>{l.split('|').find_map(|p|p.strip_prefix(&format!("{k}=")))}
fn n(s:&str)->Result<u64,String>{
 let v=s.parse::<u64>().map_err(|_|"NONCANONICAL_INTEGER_HOLD")?;
 if v.to_string()!=s{return Err("NONCANONICAL_INTEGER_HOLD".into())}Ok(v)
}
fn verify(a:&[String])->Result<String,String>{
 // verify <log353> <anchor354> <delivery355> <deliverysig> <custodianpub>
 // <custodianpin> <challenge> <min_sessions> <enrollmentpin> <rust354>
 // <rust355> <rootdelegation> <rootsig> <rootpub> <rootpin>
 // <retrieval> <retrievalsig> <expected_retrieval_sha256>
 if a.len()!=20{return Err("VERIFY_ARGUMENTS_HOLD".into())}
 let root=signed(Path::new(&a[13]),Path::new(&a[14]),Path::new(&a[15]),&a[16])?;
 let txt=std::str::from_utf8(&root).map_err(|_|"ROOT_UTF8_HOLD")?;
 let challenge=&a[8];let custodian=&a[7];let enrollment=&a[10];
 if ![challenge.as_str(),custodian.as_str(),enrollment.as_str()].iter().all(|s|h64(s)){return Err("CONTEXT_INVALID_HOLD".into())}
 if a[16]==*custodian{return Err("ROOT_ROLE_COLLAPSE_HOLD".into())}
 let min=n(&a[9])?;
 let expected=format!("SAPPHON356DELEGATE|1|root={}|custodian={custodian}|challenge={challenge}|minimum_sessions={min}|enrollment_sha256={enrollment}|root_authority=CALLER_PINNED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",a[16]);
 if txt!=expected{return Err("ROOT_DELEGATION_CONTEXT_HOLD".into())}
 let retrieval=signed(Path::new(&a[17]),Path::new(&a[18]),Path::new(&a[6]),custodian)?;
 if !h64(&a[19])||hash(&retrieval)?!=a[19]{return Err("RETRIEVAL_OUTSIDE_PIN_HOLD".into())}
 let receipt=read(Path::new(&a[4]),2048)?;
 let anchor=read(Path::new(&a[3]),2048)?;
 let rt=std::str::from_utf8(&retrieval).map_err(|_|"RETRIEVAL_UTF8_HOLD")?;
 let sequence=field(rt,"sessions").ok_or("RETRIEVAL_SESSIONS_MISSING_HOLD")?;
 let count=n(sequence)?;
 if count<min{return Err("STALE_RETRIEVAL_HOLD".into())}
 let canonical=format!("SAPPHON356RETRIEVE|1|custodian={custodian}|challenge={challenge}|sessions={count}|delivery_sha256={}|anchor_sha256={}|delegation_sha256={}|enrollment_sha256={enrollment}|channel=FILE_FIXTURE_UNVERIFIED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",hash(&receipt)?,hash(&anchor)?,hash(&root)?);
 if rt!=canonical{return Err("RETRIEVAL_CONTEXT_OR_ANCESTRY_HOLD".into())}
 let out=Command::new(&a[12]).arg("verify").args(&a[2..12]).output().map_err(|_|"NATIVE355_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE355_REJECTED_HOLD".into())}
 let proof=String::from_utf8(out.stdout).map_err(|_|"NATIVE355_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON355|1|comparison=SIGNED_CUSTODIAN_ANCHOR_HOLD|")||
 !proof.contains(&format!("|delivered_sessions={count}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|s|proof.contains(s)){
  return Err("NATIVE355_BOUNDARY_HOLD".into())}
 if root!=read(Path::new(&a[13]),2048)?||retrieval!=read(Path::new(&a[17]),2048)?||
 receipt!=read(Path::new(&a[4]),2048)?||anchor!=read(Path::new(&a[3]),2048)?{
  return Err("EVIDENCE_CHANGED_AFTER_VERIFY_HOLD".into())}
 Ok(format!("SAPPHON356|1|assessment=PINNED_ROOT_SIGNED_RETRIEVAL_HOLD|sessions={count}|root=CUSTODIAN_DELEGATION_VERIFIED|retrieval=SIGNED_FILE_FIXTURE|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn run(a:&[String])->Result<String,String>{match a.get(1).map(String::as_str){
 Some("verify")=>verify(a),_=>Err("USAGE verify <log353> <anchor354> <delivery355> <deliverysig> <custodianpub> <custodianpin> <challenge64> <min_sessions> <enrollmentpin> <rust354> <rust355> <delegation356> <delegationsig> <rootpub> <rootpin> <retrieval356> <retrievalsig> <expected_retrieval_sha256>".into())
}}
fn main(){let a:Vec<String>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(s)=>{eprintln!("HOLD:{s}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn canonical_numbers(){assert_eq!(n("13").unwrap(),13);assert!(n("013").is_err());assert!(n("-1").is_err())}
 #[test]fn pins(){assert!(h64(&"a".repeat(64)));assert!(!h64(&"A".repeat(64)))}
}