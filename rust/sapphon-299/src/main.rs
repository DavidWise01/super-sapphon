//! SAPPHON-299 — source-owned signed challenge archive reconciliation.
//! Requires independently supplied detached *files*, not independently authenticated custody.
//! Never elects a history or authorizes recovery.
use std::{collections::BTreeSet,env,fs::{self,File},io::Read,path::Path,process::{Command,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let meta=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !meta.is_file()||meta.file_type().is_symlink()||meta.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=Vec::new();
 File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_OVERSIZE_HOLD".into());}
 Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{
 let tag=format!("{k}=");s.trim().split('|').find_map(|part|part.strip_prefix(&tag))
}
fn native298(binary:&Path,op:&str,archive:&Path,anchor:Option<&Path>)->Result<String,String>{
 let mut c=Command::new(binary);c.arg(op).arg(archive);
 if let Some(a)=anchor{c.arg(a);}
 let out=c.output().map_err(|_|"NATIVE298_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err(format!("NATIVE298_{op}_REJECTED_HOLD"));}
 let s=String::from_utf8(out.stdout).map_err(|_|"NATIVE298_UTF8_HOLD")?;
 if s.len()>2048||s.lines().count()!=1||!s.starts_with("SAPPHON298|1|")||
 !s.contains("|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|"){
   return Err("NATIVE298_SECURITY_SCHEMA_HOLD".into());
 }
 Ok(s)
}
#[derive(Clone)]
struct Row{raw:String,head:String,who:String,nonce:String,proof:String,enroll:String}
struct History{rows:Vec<Row>,head:String}
fn history(binary:&Path,archive:&Path,anchor:&Path)->Result<History,String>{
 // Capture before and after the native audit/readback. External privileged concurrent
 // mutation remains outside the defended boundary; no atomic cross-host snapshot.
 let path=archive.join("signed-challenges.log");
 let before=read(&path,1048576)?;
 if before.last()!=Some(&b'\n'){return Err("ARCHIVE_TRUNCATED_HOLD".into());}
 let audit=native298(binary,"audit",archive,None)?;
 if field(&audit,"audit")!=Some("VALID_SOURCE_OWNED"){return Err("AUDIT_NOT_VALID_HOLD".into());}
 let response=native298(binary,"readback",archive,Some(anchor))?;
 if field(&response,"readback")!=Some("EXACT_SOURCE_OWNED"){return Err("DETACHED_READBACK_REJECTED_HOLD".into());}
 let after=read(&path,1048576)?;
 if before!=after{return Err("ARCHIVE_CHANGED_DURING_READBACK_HOLD".into());}
 let s=String::from_utf8(after).map_err(|_|"ARCHIVE_UTF8_HOLD")?;
 let mut rows=vec![];
 for line in s.lines(){
  let parts:Vec<_>=line.split('|').collect();
  if parts.len()!=11||parts[0]!="SAPPHON298"||parts[1]!="1"||
  parts[2].parse::<usize>().ok()!=Some(rows.len()+1)||
  !parts[4..].iter().all(|x|h64(x))||parts[3].is_empty(){
   return Err("ARCHIVE_ROW_SCHEMA_HOLD".into());
  }
  rows.push(Row{raw:line.into(),head:parts[10].into(),who:parts[3].into(),nonce:parts[4].into(),proof:parts[5].into(),enroll:parts[8].into()});
 }
 let count=field(&audit,"rows").ok_or("AUDIT_COUNT_MISSING_HOLD")?.parse::<usize>().map_err(|_|"AUDIT_COUNT_FORMAT_HOLD")?;
 let head=field(&audit,"head").ok_or("AUDIT_HEAD_MISSING_HOLD")?.to_owned();
 if count!=rows.len()||count==0||count>1024||!h64(&head)||rows.last().map(|r|r.head.as_str())!=Some(head.as_str()){
  return Err("ARCHIVE_HEAD_MISMATCH_HOLD".into());
 }
 Ok(History{rows,head})
}
fn classify(a:&History,b:&History)->(&'static str,usize){
 let common=a.rows.iter().zip(&b.rows).take_while(|(x,y)|x.raw==y.raw).count();
 let name=if common==a.rows.len()&&common==b.rows.len(){"IDENTICAL_SOURCE_OWNED_HOLD"}
 else if common==a.rows.len(){"A_PREFIX_OF_B_HOLD"}
 else if common==b.rows.len(){"B_PREFIX_OF_A_HOLD"}
 else{"DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD"};
 (name,common)
}
fn overlapping(a:&History,b:&History,common:usize)->(usize,usize,usize){
 let mut seen=BTreeSet::<(&str,&str)>::new();
 let mut by_custodian=BTreeSet::<(&str,&str)>::new();
 for r in &a.rows[common..]{seen.insert((&r.who,&r.nonce));by_custodian.insert((&r.who,&r.nonce));}
 let mut same_nonce=0;let mut different_proof=0;let mut enrollment_fork=0;
 for r in &b.rows[common..]{
  if seen.iter().any(|(_,nonce)|*nonce==r.nonce){same_nonce+=1;}
  for x in &a.rows[common..]{
   if x.who==r.who&&x.nonce==r.nonce&&x.proof!=r.proof{different_proof+=1;}
   if x.who==r.who&&x.enroll!=r.enroll{enrollment_fork+=1;}
  }
 }
 (same_nonce,different_proof,enrollment_fork)
}
fn operate(a:&[String])->Result<String,String>{
 if a.len()!=7||a[1]!="compare"{return Err("USAGE compare <rust298> <archiveA> <anchorA> <archiveB> <anchorB>".into());}
 let bin=Path::new(&a[2]);
 let left=history(bin,Path::new(&a[3]),Path::new(&a[4]))?;
 let right=history(bin,Path::new(&a[5]),Path::new(&a[6]))?;
 let (classification,common)=classify(&left,&right);
 let (shared_nonces,conflicting_proofs,enrollment_forks)=overlapping(&left,&right,common);
 Ok(format!("SAPPHON299|1|classification={classification}|common_prefix_rows={common}|rows_a={}|rows_b={}|suffix_a={}|suffix_b={}|head_a={}|head_b={}|cross_suffix_reused_challenges={shared_nonces}|cross_suffix_conflicting_proofs={conflicting_proofs}|cross_suffix_enrollment_forks={enrollment_forks}|detached_readback=EXACT_BOTH|both_retained=true|independent_custody=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|recovery_authorized=false|lock_cleared=false|decision=HOLD|watermark=.dlw",left.rows.len(),right.rows.len(),left.rows.len()-common,right.rows.len()-common,left.head,right.head))
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn fake(lines:&[&str])->History{History{rows:lines.iter().map(|s|Row{raw:(*s).into(),head:"a".repeat(64),who:"w".into(),nonce:"b".repeat(64),proof:"c".repeat(64),enroll:"d".repeat(64)}).collect(),head:"a".repeat(64)}}
 #[test]fn equal(){assert_eq!(classify(&fake(&["a","b"]),&fake(&["a","b"])),("IDENTICAL_SOURCE_OWNED_HOLD",2));}
 #[test]fn forward_prefix(){assert_eq!(classify(&fake(&["a"]),&fake(&["a","b"])),("A_PREFIX_OF_B_HOLD",1));}
 #[test]fn reverse_prefix(){assert_eq!(classify(&fake(&["a","b"]),&fake(&["a"])),("B_PREFIX_OF_A_HOLD",1));}
 #[test]fn fork(){assert_eq!(classify(&fake(&["a","x"]),&fake(&["a","y"])),("DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD",1));}
}
