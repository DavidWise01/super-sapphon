//! SAPPHON-392 — frozen cross-epoch historical archive reconciliation.
//! Both original pins and archives are source-owned in qualification: HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
fn hex(x:&str)->bool{x.len()==64&&x.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let v=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(v){return Err("SHA_FORMAT_HOLD".into())}Ok(v.to_owned())
}
fn read(p:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"HISTORICAL_EVIDENCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err("HISTORICAL_EVIDENCE_TYPE_HOLD".into())}
 let mut x=Vec::new();File::open(p).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(max+1).read_to_end(&mut x).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if x.len() as u64>max{return Err("EVIDENCE_CAP_HOLD".into())}Ok(x)
}
fn count(x:&str)->Result<usize,String>{
 let v=x.parse::<usize>().map_err(|_|"COUNT_FORMAT_HOLD")?;
 if v==0||v>8192||v.to_string()!=x{return Err("COUNT_NONCANONICAL_HOLD".into())}Ok(v)
}
fn evidence(d:&str,i:usize,r:&str,k:&str)->PathBuf{Path::new(d).join(format!("{i:06}.{r}.{k}"))}
fn invoke391(a:&[String],prior:bool,n:usize)->Result<(),String>{
 let (ledger,cp,pin,archive,num,manifest,ap) = if prior {(2,3,4,15,16,17,18)}else{(5,6,7,19,20,21,22)};
 let output=Command::new(&a[12]).arg("verify").args([
 &a[ledger],&a[cp],&a[pin],&a[8],&a[9],&a[10],&a[11],&a[13],&a[14],
 &a[archive],&a[num],&a[manifest],&a[ap]
 ]).output().map_err(|_|"NATIVE391_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err(if prior{"PRIOR_FROZEN_ARCHIVE_REJECTED_HOLD"}else{"SUCCESSOR_FROZEN_ARCHIVE_REJECTED_HOLD"}.into())}
 let proof=String::from_utf8(output.stdout).map_err(|_|"NATIVE391_PROOF_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON391|1|assessment=FROZEN_CROSS_SESSION_CUSTODY_CLAIM_ARCHIVE_HOLD|")||
 !proof.contains(&format!("|challenges={n}|"))||
 !proof.contains(&format!("|signature_checks={}|",n*2))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|x|proof.contains(x)){
  return Err("NATIVE391_CONSTITUTION_HOLD".into())}Ok(())
}
fn run(a:&[String])->Result<String,String>{
 // verify prior_ledger prior_cp prior_pin successor_ledger successor_cp successor_pin
 // root enroll ca cb rust381 rust380 rust379 prior_archive prior_count prior_manifest prior_archive_pin
 // successor_archive successor_count successor_manifest successor_archive_pin
 if a.len()!=23||a.get(1).map(String::as_str)!=Some("verify"){
  return Err("USAGE verify <prior_ledger389> <prior_checkpoint389> <prior_fixedpin> <successor_ledger389> <successor_checkpoint389> <successor_fixedpin> <root> <enroll367> <ca> <cb> <rust391> <rust390> <rust389> <prior_archive> <prior_count> <prior_manifest> <prior_manifest_fixedpin> <successor_archive> <successor_count> <successor_manifest> <successor_manifest_fixedpin>".into())}
 if ![&a[4],&a[7],&a[8],&a[9],&a[10],&a[11],&a[18],&a[22]].iter().all(|s|hex(s))||a[10]==a[11]{
  return Err("FROZEN_EXPECTATIONS_HOLD".into())}
 let p=count(&a[16])?;let q=count(&a[20])?;
 if q<=p{return Err("SUCCESSOR_NOT_STRICTLY_NEW_HOLD".into())}
 // An immutable-format prefix must survive both as ledger bytes and original cross-epoch signed evidence.
 let old=read(Path::new(&a[2]),8*1024*1024)?;
 let new=read(Path::new(&a[5]),8*1024*1024)?;
 if !old.ends_with(b"\n")||!new.starts_with(&old){return Err("CROSS_EPOCH_LEDGER_PREFIX_FORK_HOLD".into())}
 let old_entries=old.split(|c|*c==b'\n').filter(|x|!x.is_empty()).count();
 let new_entries=new.split(|c|*c==b'\n').filter(|x|!x.is_empty()).count();
 if old_entries!=p+1||new_entries!=q+1{return Err("LEDGER_ARCHIVE_HIGHWATER_MISMATCH_HOLD".into())}
 let old_manifest=read(Path::new(&a[17]),8*1024*1024)?;
 let new_manifest=read(Path::new(&a[21]),8*1024*1024)?;
 if hash(&old_manifest)?!=a[18]||hash(&new_manifest)?!=a[22]{
  return Err("HISTORICAL_ARCHIVE_PIN_MISMATCH_HOLD".into())}
 for i in 1..=p{for role in ["a","b"]{for kind in ["claim","sig","pub"]{
  let x=read(&evidence(&a[15],i,role,kind),4096)?;
  let y=read(&evidence(&a[19],i,role,kind),4096)?;
  if x!=y{return Err("ORIGINAL_ARCHIVE_BYTES_NOT_PRESERVED_HOLD".into())}
 }}}
 invoke391(a,true,p)?;
 invoke391(a,false,q)?;
 if old!=read(Path::new(&a[2]),8*1024*1024)?||new!=read(Path::new(&a[5]),8*1024*1024)?||
 old_manifest!=read(Path::new(&a[17]),8*1024*1024)?||new_manifest!=read(Path::new(&a[21]),8*1024*1024)?{
  return Err("HISTORICAL_RECONCILIATION_RACE_HOLD".into())}
 Ok(format!("SAPPHON392|1|assessment=FROZEN_CROSS_SESSION_ARCHIVE_SUCCESSION_RECONCILED_HOLD|prior_challenges={p}|successor_challenges={q}|historical_signatures_reverified={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",(p+q)*2))
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn canonical_count(){assert_eq!(count("2").unwrap(),2);assert!(count("02").is_err());assert!(count("0").is_err());}
}