//! SAPPHON-301 — read-only topology of three SOURCE-OWNED archives.
//! Same-controller re-signing is not independent custody. HOLD is invariant.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn ident(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("HASH_STDIN_HOLD")?.write_all(b).map_err(|_|"HASH_WRITE_HOLD")?;
 let out=p.wait_with_output().map_err(|_|"HASH_WAIT_HOLD")?;
 if !out.status.success(){return Err("HASH_FAILED_HOLD".into());}
 let t=String::from_utf8(out.stdout).map_err(|_|"HASH_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("HASH_EMPTY_HOLD")?;
 if !h64(h){return Err("HASH_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err("FILE_SIZE_TYPE_HOLD".into());}
 let mut b=vec![];File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(max+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>max{return Err("FILE_CHANGED_HOLD".into());}Ok(b)
}
#[derive(Debug,Clone)]
struct Identity{slot:String,domain:String,controller:String,key:String}
fn manifest(path:&Path)->Result<([Identity;3],String),String>{
 let bytes=read(path,4096)?;
 if !bytes.ends_with(b"\n"){return Err("MANIFEST_TRUNCATED_HOLD".into());}
 let s=String::from_utf8(bytes).map_err(|_|"MANIFEST_UTF8_HOLD")?;
 let lines:Vec<_>=s.lines().collect();
 if lines.len()!=4{return Err("MANIFEST_LINE_COUNT_HOLD".into());}
 let mut rows=vec![];
 for (i,line) in lines[..3].iter().enumerate(){
  let parts:Vec<_>=line.split('|').collect();
  if parts.len()!=7||parts[0]!="SAPPHON301"||parts[1]!="1"||parts[2]!=["A","B","C"][i]||
   parts[6]!="enrollment=SOURCE_OWNED"||!ident(parts[3])||!ident(parts[4])||!h64(parts[5]){
   return Err("MANIFEST_CANONICAL_SCHEMA_HOLD".into());
  }
  rows.push(Identity{slot:parts[2].into(),domain:parts[3].into(),controller:parts[4].into(),key:parts[5].into()});
 }
 let body=lines[..3].join("\n")+"\n";
 let actual=lines[3].strip_prefix("MANIFEST_SHA256|").ok_or("MANIFEST_DIGEST_MISSING_HOLD")?;
 if !h64(actual)||sha(body.as_bytes())?!=actual{return Err("MANIFEST_DIGEST_MISMATCH_HOLD".into());}
 Ok((rows.try_into().map_err(|_|"MANIFEST_ROWS_HOLD")?,actual.to_owned()))
}
fn fields<'a>(s:&'a str,key:&str)->Option<&'a str>{
 let prefix=format!("{key}=");s.trim().split('|').find_map(|p|p.strip_prefix(&prefix))
}
fn native300(bin:&Path,args:&[String])->Result<String,String>{
 let out=Command::new(bin).arg("reconcile").args(args).output().map_err(|_|"NATIVE300_MISSING_HOLD")?;
 if !out.status.success(){return Err("NATIVE300_RECONCILIATION_REJECTED_HOLD".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"NATIVE300_UTF8_HOLD")?;
 if s.lines().count()!=1||s.len()>4096||!s.starts_with("SAPPHON300|1|")||
 !s.contains("|three_source_owned_claims=true|all_branches_retained=true|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|lock_cleared=false|decision=HOLD|"){
  return Err("NATIVE300_UNTRUSTED_HOLD".into());
 }
 for slot in ["a","b","c"]{
  if !fields(&s,&format!("head_{slot}")).is_some_and(h64){return Err("NATIVE300_MISSING_HEAD_HOLD".into());}
 }
 Ok(s)
}
fn assess(manifest:&[Identity;3],digest:&str,source:&str)->Result<String,String>{
 let control_same=manifest.iter().all(|m|m.controller==manifest[0].controller);
 let key_same=manifest.iter().all(|m|m.key==manifest[0].key);
 let unique_controllers=manifest.iter().map(|m|m.controller.as_str()).collect::<std::collections::BTreeSet<_>>().len();
 let unique_domains=manifest.iter().map(|m|m.domain.as_str()).collect::<std::collections::BTreeSet<_>>().len();
 let unique_keys=manifest.iter().map(|m|m.key.as_str()).collect::<std::collections::BTreeSet<_>>().len();
 let class=fields(source,"classification").ok_or("NATIVE300_CLASS_MISSING_HOLD")?;
 let same=class=="THREE_IDENTICAL_SOURCE_OWNED_HOLD";
 let decision=if control_same{"SHARED_CONTROLLER_NO_QUORUM_HOLD"}
  else if unique_controllers<3{"CONTROLLER_COLLISION_NO_QUORUM_HOLD"}
  else if unique_domains<3||unique_keys<3{"IDENTITY_OR_KEY_COLLISION_NO_QUORUM_HOLD"}
  else{"THREE_UNVERIFIED_CONTROLLER_CLAIMS_NO_QUORUM_HOLD"};
 Ok(format!("SAPPHON301|1|topology={decision}|underlying={class}|manifest_sha256={digest}|controller_claims={unique_controllers}|domain_claims={unique_domains}|key_claims={unique_keys}|all_same_controller={control_same}|all_same_key={key_same}|all_same_history={same}|coordinated_rewrite_detection=UNPROVEN|externally_pinned_highwater=ABSENT|separate_custody_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|lock_cleared=false|decision=HOLD|watermark=.dlw"))
}
fn operate(a:&[String])->Result<String,String>{
 if a.len()!=12||a[1]!="assess"{return Err("USAGE assess <rust300> <rust299> <rust298> <manifest> <archiveA> <anchorA> <archiveB> <anchorB> <archiveC> <anchorC>".into());}
 let (ids,digest)=manifest(Path::new(&a[5]))?;
 let original=native300(Path::new(&a[2]),&[a[3].clone(),a[4].clone(),a[6].clone(),a[7].clone(),a[8].clone(),a[9].clone(),a[10].clone(),a[11].clone()])?;
 assess(&ids,&digest,&original)
}
fn main(){let args:Vec<_>=env::args().collect();match operate(&args){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn digest_known(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn identifier_rejects_path(){assert!(!ident("../controller"));assert!(ident("shared_controller"));}
 #[test]fn self_claim_never_authority(){let ids=[Identity{slot:"A".into(),domain:"a".into(),controller:"one".into(),key:"a".repeat(64)},Identity{slot:"B".into(),domain:"b".into(),controller:"two".into(),key:"b".repeat(64)},Identity{slot:"C".into(),domain:"c".into(),controller:"three".into(),key:"c".repeat(64)}];let s=assess(&ids,&"d".repeat(64),"SAPPHON300|1|classification=THREE_IDENTICAL_SOURCE_OWNED_HOLD|").unwrap();assert!(s.contains("THREE_UNVERIFIED_CONTROLLER_CLAIMS_NO_QUORUM_HOLD"));assert!(s.contains("independent_witnesses=0"));}
}
