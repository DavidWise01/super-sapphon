//! SAPPHON-391 — frozen historical signed challenge-response archive.
//! Observation-only: local custody and a caller-supplied outside pin remain HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
fn sha(data:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(data).map_err(|_|"SHA_STDIN_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let v=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let x=v.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(x){return Err("SHA_FORMAT_HOLD".into())}Ok(x.into())
}
fn hex(v:&str)->bool{v.len()==64&&v.bytes().all(|c|c.is_ascii_hexdigit()&&!c.is_ascii_uppercase())}
fn number(v:&str)->Result<usize,String>{
 let n=v.parse::<usize>().map_err(|_|"COUNT_FORMAT_HOLD")?;
 if n==0||n>8192||n.to_string()!=v{return Err("COUNT_NONCANONICAL_HOLD".into())}Ok(n)
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"EVIDENCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("EVIDENCE_TYPE_HOLD".into())}
 let mut b=Vec::new();File::open(p).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("EVIDENCE_CAP_HOLD".into())}Ok(b)
}
fn inventory(dir:&Path,n:usize,root:&str,enroll:&str,a:&str,b:&str)->Result<String,String>{
 if ![root,enroll,a,b].iter().all(|v|hex(v))||a==b{return Err("FROZEN_ENROLLMENT_HOLD".into())}
 let m=fs::symlink_metadata(dir).map_err(|_|"ARCHIVE_MISSING_HOLD")?;
 if !m.is_dir()||m.file_type().is_symlink(){return Err("ARCHIVE_TYPE_HOLD".into())}
 let mut t=format!("SAPPHON391ARCHIVE|1|challenges={n}|root={root}|enrollment367={enroll}|custodian_a={a}|custodian_b={b}|retention=SOURCE_OWNED_LOCAL_ONLY|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 for i in 1..=n{for role in ["a","b"]{for kind in ["claim","sig","pub"]{
  let p=dir.join(format!("{i:06}.{role}.{kind}"));
  let bytes=read(&p,4096)?;
  t.push_str(&format!("SAPPHON391FILE|1|index={i}|role={role}|kind={kind}|size={}|sha256={}|decision=HOLD|watermark=.dlw\n",bytes.len(),sha(&bytes)?));
 }}}
 Ok(t)
}
fn seal(text:&str)->Result<String,String>{
 Ok(format!("{text}SAPPHON391PIN|1|sha256={}|decision=HOLD|watermark=.dlw\n",sha(text.as_bytes())?))
}
fn capture(a:&[String])->Result<String,String>{
 if a.len()!=8{return Err("CAPTURE_ARGUMENTS_HOLD".into())}
 let n=number(&a[3])?;
 let original=seal(&inventory(Path::new(&a[2]),n,&a[4],&a[5],&a[6],&a[7])?)?;
 Ok(format!("{original}OUTSIDE_SHA256|{}",sha(original.as_bytes())?))
}
fn verify(a:&[String])->Result<String,String>{
 // verify <ledger389> <checkpoint389> <original_pin389> <root> <enroll367>
 // <custA> <custB> <rust390> <rust389> <response_archive> <challenges>
 // <original_manifest391> <original_manifest_pin>
 if a.len()!=15{return Err("VERIFY_ARGUMENTS_HOLD".into())}
 if ![&a[4],&a[5],&a[6],&a[7],&a[8],&a[14]].iter().all(|s|hex(s))||a[7]==a[8]{
  return Err("ORIGINAL_PINS_HOLD".into())}
 let n=number(&a[12])?;
 let manifest=read(Path::new(&a[13]),8*1024*1024)?;
 if sha(&manifest)?!=a[14]{return Err("ORIGINAL_ARCHIVE_PIN_MISMATCH_HOLD".into())}
 let actual=seal(&inventory(Path::new(&a[11]),n,&a[5],&a[6],&a[7],&a[8])?)?;
 if actual.as_bytes()!=manifest{return Err("HISTORICAL_RESPONSES_REPLACED_HOLD".into())}
 let ledger=read(Path::new(&a[2]),8*1024*1024)?;
 let checkpoint=read(Path::new(&a[3]),2048)?;
 // Reverify every original Ed25519 custody claim, beyond the first anchored prefix.
 let result=Command::new(&a[9]).arg("verify").args([
 &a[2],&a[3],&a[4],&a[5],&a[6],&a[7],&a[8],&a[10],&a[11],&"1".to_string()
 ]).output().map_err(|_|"NATIVE390_UNAVAILABLE_HOLD")?;
 if !result.status.success(){return Err("NATIVE390_HISTORICAL_SIGNATURES_REJECTED_HOLD".into())}
 let proof=String::from_utf8(result.stdout).map_err(|_|"NATIVE390_OUTPUT_UTF8_HOLD")?;
 if proof.lines().count()!=1||
 !proof.starts_with("SAPPHON390|1|assessment=COMPLETE_CROSS_SESSION_CLAIM_ED25519_REVERIFICATION_HOLD|")||
 !proof.contains(&format!("|historical_challenges={n}|"))||
 !proof.contains(&format!("|reverified_signatures={}|",n*2))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|v|proof.contains(v)){
  return Err("NATIVE390_CONSTITUTION_HOLD".into())}
 if ledger!=read(Path::new(&a[2]),8*1024*1024)?||
 checkpoint!=read(Path::new(&a[3]),2048)?||
 manifest!=read(Path::new(&a[13]),8*1024*1024)?||
 actual!=seal(&inventory(Path::new(&a[11]),n,&a[5],&a[6],&a[7],&a[8])?)?{
  return Err("SOURCE_CHANGED_DURING_VERIFICATION_HOLD".into())}
 Ok(format!("SAPPHON391|1|assessment=FROZEN_CROSS_SESSION_CUSTODY_CLAIM_ARCHIVE_HOLD|challenges={n}|signature_checks={}|archive=SOURCE_OWNED_LOCAL_ONLY|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",n*2))
}
fn main(){
 let a:Vec<_>=env::args().collect();
 let result=match a.get(1).map(String::as_str){Some("capture")=>capture(&a),Some("verify")=>verify(&a),_=>Err("USAGE capture <archive> <count> <root> <enroll367> <ca> <cb> | verify <ledger389> <checkpoint389> <original_pin389> <root> <enroll367> <ca> <cb> <rust390> <rust389> <archive> <count> <manifest> <fixed_manifest_pin>".into())};
 match result{Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn noncanonical(){assert_eq!(number("2").unwrap(),2);assert!(number("02").is_err());assert!(number("0").is_err());}
}