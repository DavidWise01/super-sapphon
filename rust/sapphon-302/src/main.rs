//! SAPPHON-302: a caller-held highwater reference against coordinated local rewrites.
//! The verifier does not authenticate WHERE the pin was kept; this is a simulated
//! external pin. All outcomes retain recovery=HOLD and admission=DENY.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|x|x.is_ascii_hexdigit()&&!x.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("HASH_STDIN_HOLD")?.write_all(b).map_err(|_|"HASH_WRITE_HOLD")?;
 let out=p.wait_with_output().map_err(|_|"HASH_WAIT_HOLD")?;
 if !out.status.success(){return Err("HASH_FAILURE_HOLD".into());}
 let output=String::from_utf8(out.stdout).map_err(|_|"HASH_UTF8_HOLD")?;
 let digest=output.split_whitespace().next().ok_or("HASH_EMPTY_HOLD")?;
 if !h64(digest){return Err("HASH_FORMAT_HOLD".into());} Ok(digest.into())
}
fn file(p:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("FILE_SIZE_TYPE_HOLD".into());}
 let mut b=vec![];File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>limit{return Err("FILE_SIZE_RACE_HOLD".into());}
 Ok(b)
}
fn field<'a>(s:&'a str,key:&str)->Option<&'a str>{
 let prefix=format!("{key}=");s.trim_end_matches('\n').split('|').find_map(|f|f.strip_prefix(&prefix))
}
fn trio(binary:&Path,paths:&[String])->Result<(String,[String;3]),String>{
 let out=Command::new(binary).arg("reconcile").args(paths).output().map_err(|_|"NATIVE300_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE300_ARCHIVE_INVALID_HOLD".into());}
 let text=String::from_utf8(out.stdout).map_err(|_|"NATIVE300_UTF8_HOLD")?;
 if text.len()>4096||text.lines().count()!=1||
 !text.starts_with("SAPPHON300|1|")||
 !text.contains("|three_source_owned_claims=true|all_branches_retained=true|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|lock_cleared=false|decision=HOLD|"){
  return Err("NATIVE300_UNTRUSTED_HOLD".into());
 }
 let kind=field(&text,"classification").ok_or("NATIVE300_CLASS_HOLD")?;
 if !["THREE_IDENTICAL_SOURCE_OWNED_HOLD","A_B_AGREE_C_UNSELECTED_HOLD","A_C_AGREE_B_UNSELECTED_HOLD","B_C_AGREE_A_UNSELECTED_HOLD","THREE_WAY_ANCESTRY_OR_PREFIX_UNRESOLVED_HOLD","THREE_MUTUALLY_DIVERGENT_HOLD"].contains(&kind){
  return Err("NATIVE300_CLASS_INVALID_HOLD".into());
 }
 let heads=[field(&text,"head_a"),field(&text,"head_b"),field(&text,"head_c")];
 if !heads.iter().all(|h|h.is_some_and(h64)){return Err("NATIVE300_HEAD_INVALID_HOLD".into());}
 Ok((kind.into(),heads.map(|h|h.unwrap().into())))
}
fn pin_body(class:&str,heads:&[String;3],challenge:&str)->Result<String,String>{
 if !h64(challenge){return Err("NONCE_FORMAT_HOLD".into());}
 if !["THREE_IDENTICAL_SOURCE_OWNED_HOLD","A_B_AGREE_C_UNSELECTED_HOLD","A_C_AGREE_B_UNSELECTED_HOLD","B_C_AGREE_A_UNSELECTED_HOLD","THREE_WAY_ANCESTRY_OR_PREFIX_UNRESOLVED_HOLD","THREE_MUTUALLY_DIVERGENT_HOLD"].contains(&class)||!heads.iter().all(|h|h64(h)){
  return Err("PIN_INPUT_INVALID_HOLD".into());
 }
 Ok(format!("SAPPHON302PIN|1|challenge={challenge}|head_a={}|head_b={}|head_c={}|classification={class}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",heads[0],heads[1],heads[2]))
}
struct Pin{challenge:String,class:String,heads:[String;3],digest:String}
fn pin(p:&Path)->Result<Pin,String>{
 let data=file(p,2048)?;let s=String::from_utf8(data).map_err(|_|"PIN_UTF8_HOLD")?;
 if !s.ends_with('\n')||s.lines().count()!=2{return Err("PIN_LINES_HOLD".into());}
 let ls:Vec<_>=s.lines().collect();
 let f:Vec<_>=ls[0].split('|').collect();
 if f.len()!=14||f[0]!="SAPPHON302PIN"||f[1]!="1"||
 f[7]!="custody=CALLER_RETAINED_UNVERIFIED"||f[8]!="independent_authentication=UNVERIFIED"||
 f[9]!="admission=DENY"||f[10]!="winner=NONE"||f[11]!="recovery_authorized=false"||
 f[12]!="decision=HOLD"||f[13]!="watermark=.dlw"{return Err("PIN_SCHEMA_HOLD".into());}
 let ch=f[2].strip_prefix("challenge=").ok_or("PIN_CHALLENGE_HOLD")?;
 let heads=[
  f[3].strip_prefix("head_a=").ok_or("PIN_HEAD_A_HOLD")?.to_owned(),
  f[4].strip_prefix("head_b=").ok_or("PIN_HEAD_B_HOLD")?.to_owned(),
  f[5].strip_prefix("head_c=").ok_or("PIN_HEAD_C_HOLD")?.to_owned()];
 let class=f[6].strip_prefix("classification=").ok_or("PIN_CLASS_HOLD")?;
 if pin_body(class,&heads,ch)?.trim_end_matches('\n')!=ls[0]{return Err("PIN_NONCANONICAL_HOLD".into());}
 let digest=ls[1].strip_prefix("PIN_SHA256|").ok_or("PIN_DIGEST_HOLD")?;
 if !h64(digest)||sha(pin_body(class,&heads,ch)?.as_bytes())?!=digest{return Err("PIN_DIGEST_MISMATCH_HOLD".into());}
 Ok(Pin{challenge:ch.into(),class:class.into(),heads,digest:digest.into()})
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("capture"),13)=>{
   // capture <300> <299> <298> A anchorA B anchorB C anchorC nonce stdout
   if a[12]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   let (class,heads)=trio(Path::new(&a[2]),&a[3..11])?;
   let body=pin_body(&class,&heads,&a[11])?;
   Ok(format!("{}PIN_SHA256|{}",body,sha(body.as_bytes())?).trim_end_matches('\n').into())
  },
  (Some("verify"),13)=>{
   // verify <pin> <300> <299> <298> A anchorA B anchorB C anchorC challenge
   let reference=pin(Path::new(&a[2]))?;
   if !h64(&a[12])||reference.challenge!=a[12]{return Err("PIN_CHALLENGE_MISMATCH_HOLD".into());}
   let (class,heads)=trio(Path::new(&a[3]),&a[4..12])?;
   if heads!=reference.heads||class!=reference.class{return Err("COORDINATED_REWRITE_DETECTED_BY_RETAINED_PIN_HOLD".into());}
   Ok(format!("SAPPHON302|1|verification=EXACT_CALLER_PINNED_HIGHWATER|pin_sha256={}|head_a={}|head_b={}|head_c={}|challenge={}|independent_custody=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",reference.digest,heads[0],heads[1],heads[2],reference.challenge))
  },
  _=>Err("USAGE capture <rust300> <rust299> <rust298> <A> <anchorA> <B> <anchorB> <C> <anchorC> <nonce64> stdout | verify <pin> <rust300> <rust299> <rust298> <A> <anchorA> <B> <anchorB> <C> <anchorC> <nonce64>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn hash_known(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn pin_non_authoritative(){let b=pin_body("THREE_IDENTICAL_SOURCE_OWNED_HOLD",&["a".repeat(64),"b".repeat(64),"c".repeat(64)],&"d".repeat(64)).unwrap();assert!(b.contains("custody=CALLER_RETAINED_UNVERIFIED"));assert!(b.contains("recovery_authorized=false"));}
 #[test]fn malformed_nonce(){assert!(pin_body("THREE_IDENTICAL_SOURCE_OWNED_HOLD",&["a".repeat(64),"b".repeat(64),"c".repeat(64)],"short").is_err());}
}
