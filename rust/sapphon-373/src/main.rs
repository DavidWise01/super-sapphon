//! SAPPHON-373 — archival survival under compromised current keys.
//! Frozen archive manifest is caller-held and not proof of independent custody.
//! Historical Ed25519 verification delegated to SAPPHON-372; all outcomes HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const ARCHIVE_CAP:u64=2048;
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let token=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(token){return Err("SHA_FORMAT_HOLD".into())}
 Ok(token.to_string())
}
fn read(path:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"HISTORICAL_ASSET_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("HISTORICAL_ASSET_TYPE_HOLD".into())}
 let mut b=Vec::new();File::open(path).map_err(|_|"HISTORICAL_ASSET_OPEN_HOLD")?.take(limit+1).read_to_end(&mut b).map_err(|_|"HISTORICAL_ASSET_READ_HOLD")?;
 if b.len() as u64>limit{return Err("HISTORICAL_ASSET_LIMIT_HOLD".into())}Ok(b)
}
fn number(s:&str)->Result<usize,String>{
 let n=s.parse::<usize>().map_err(|_|"NONCANONICAL_INTEGER_HOLD")?;
 if n.to_string()!=s||n==0||n>8192{return Err("INTEGER_LIMIT_HOLD".into())}Ok(n)
}
fn paths(dir:&Path,i:usize,role:&str,kind:&str)->PathBuf{dir.join(format!("{i:06}.{role}.{kind}"))}
fn inventory(dir:&Path,records:usize,root:&str,enrollment:&str,ca:&str,cb:&str)->Result<String,String>{
 if ![root,enrollment,ca,cb].iter().all(|s|hex(s))||ca==cb{return Err("INVENTORY_IDENTITY_HOLD".into())}
 let m=fs::symlink_metadata(dir).map_err(|_|"ARCHIVE_DIRECTORY_UNAVAILABLE_HOLD")?;
 if !m.is_dir()||m.file_type().is_symlink(){return Err("ARCHIVE_DIRECTORY_TYPE_HOLD".into())}
 let mut body=format!("SAPPHON373ARCHIVE|1|records={records}|root={root}|enrollment367={enrollment}|custodian_a={ca}|custodian_b={cb}|retention=LOCAL_FILE_ONLY|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 for i in 1..=records{
  for role in ["a","b"]{
   for kind in ["receipt","sig","pub"]{
    let data=read(&paths(dir,i,role,kind),ARCHIVE_CAP)?;
    let digest=hash(&data)?;
    body.push_str(&format!("SAPPHON373FILE|1|epoch={i}|role={role}|kind={kind}|size={}|sha256={digest}|decision=HOLD|watermark=.dlw\n",data.len()));
   }
  }
 }
 Ok(body)
}
fn pin_manifest(body:&str)->Result<String,String>{
 let digest=hash(body.as_bytes())?;
 Ok(format!("{body}SAPPHON373PIN|1|sha256={digest}|decision=HOLD|watermark=.dlw\n"))
}
fn capture(a:&[String])->Result<String,String>{
 // capture <archive_dir> <records> <root> <enroll367> <cust_a> <cust_b>
 if a.len()!=8{return Err("CAPTURE_ARGUMENTS_HOLD".into())}
 let n=number(&a[3])?;
 let manifest=pin_manifest(&inventory(Path::new(&a[2]),n,&a[4],&a[5],&a[6],&a[7])?)?;
 Ok(format!("{manifest}OUTSIDE_SHA256|{}",hash(manifest.as_bytes())?))
}
fn verify(a:&[String])->Result<String,String>{
 // verify <history371> <anchor371> <fixed_history_pin> <root> <enroll367> <ca> <cb>
 // <rust372> <rust371> <archive> <records> <frozen_manifest> <fixed_manifest_pin>
 if a.len()!=15{return Err("VERIFY_ARGUMENTS_HOLD".into())}
 if ![&a[4],&a[5],&a[6],&a[7],&a[8],&a[14]].iter().all(|s|hex(s))||a[7]==a[8]{
  return Err("FROZEN_PINS_INVALID_HOLD".into())}
 let n=number(&a[12])?;
 let manifest_file=Path::new(&a[13]);
 let frozen=read(manifest_file,8*1024*1024)?;
 if hash(&frozen)?!=a[14]{return Err("FROZEN_ARCHIVE_PIN_MISMATCH_HOLD".into())}
 let expected=pin_manifest(&inventory(Path::new(&a[11]),n,&a[5],&a[6],&a[7],&a[8])?)?;
 if frozen!=expected.as_bytes(){return Err("ARCHIVE_REPLACED_OR_INCOMPLETE_HOLD".into())}
 let history=read(Path::new(&a[2]),8*1024*1024)?;
 let checkpoint=read(Path::new(&a[3]),2048)?;
 let output=Command::new(&a[9]).arg("verify")
  .args([&a[2],&a[3],&a[4],&a[5],&a[6],&a[7],&a[8],&a[10],&a[11],&"1".to_string()])
  .output().map_err(|_|"NATIVE372_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("NATIVE372_SIGNATURE_ARCHIVE_REJECTED_HOLD".into())}
 let proof=String::from_utf8(output.stdout).map_err(|_|"NATIVE372_UTF8_HOLD")?;
 if proof.lines().count()!=1||
  !proof.starts_with("SAPPHON372|1|assessment=COMPLETE_REVERIFIED_ED25519_CUSTODY_HISTORY_HOLD|")||
  !proof.contains(&format!("|historical_records={n}|"))||
  !proof.contains(&format!("|signature_checks={}|",n*2))||
  !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|v|proof.contains(v)){
  return Err("NATIVE372_BOUNDARY_HOLD".into())}
 if history!=read(Path::new(&a[2]),8*1024*1024)?||
 checkpoint!=read(Path::new(&a[3]),2048)?||
 frozen!=read(manifest_file,8*1024*1024)?||
 expected!=pin_manifest(&inventory(Path::new(&a[11]),n,&a[5],&a[6],&a[7],&a[8])?)?{
  return Err("ARCHIVE_CHANGED_DURING_CHALLENGE_HOLD".into())}
 Ok(format!("SAPPHON373|1|assessment=FROZEN_ARCHIVE_AND_ALL_ED25519_RECEIPTS_HOLD|historical_records={n}|verified_signatures={}|historical_retention=LOCAL_FILE_ONLY|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",n*2))
}
fn run(a:&[String])->Result<String,String>{match a.get(1).map(String::as_str){
 Some("capture")=>capture(a),Some("verify")=>verify(a),
 _=>Err("USAGE capture <archive_dir> <records> <root> <enroll367> <ca> <cb> | verify <history371> <anchor371> <fixed_history_pin> <root> <enroll367> <ca> <cb> <rust372> <rust371> <archive_dir> <records> <frozen_manifest> <fixed_manifest_pin>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn noncanonical(){assert_eq!(number("2").unwrap(),2);assert!(number("02").is_err());assert!(number("0").is_err())}
}