//! SAPPHON-292 read-only source-owned enrollment and cross-session key continuity.
//! Enrollment self-hashes are not an external trust root. No custody admission.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex64(x:&str)->bool{x.len()==64&&x.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn label(x:&str)->bool{!x.is_empty()&&x.len()<=40&&x.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_UNAVAILABLE")?;
 p.stdin.take().ok_or("HASH_STDIN")?.write_all(b).map_err(|_|"HASH_INPUT")?;
 let o=p.wait_with_output().map_err(|_|"HASH_WAIT")?;
 if !o.status.success(){return Err("HASH_FAILED".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"HASH_ENCODING")?;
 let h=s.split_whitespace().next().ok_or("HASH_EMPTY")?;
 if !hex64(h){return Err("HASH_MALFORMED".into());}Ok(h.into())
}
fn read(p:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("FILE_TYPE_OR_SIZE_HOLD".into());}
 let mut v=vec![];File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut v).map_err(|_|"FILE_READ_HOLD")?;
 if v.len() as u64>limit{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(v)
}
#[derive(Clone)]
struct Enrolled{identity:String,key:String,digest:String}
fn body(who:&str,key:&str)->String{
 format!("SAPPHON292|1|custodian={who}|public_key_sha256={key}|enrollment=SOURCE_OWNED|independent_authentication=UNVERIFIED|admission=DENY|recovery_authorized=false|decision=HOLD|watermark=.dlw\n")
}
fn create(who:&str,key:&Path)->Result<String,String>{
 if !label(who){return Err("INVALID_CUSTODIAN_HOLD".into());}
 let b=read(key,8192)?;
 if b.is_empty(){return Err("EMPTY_PUBLIC_KEY_HOLD".into());}
 let raw=body(who,&sha(&b)?);
 Ok(format!("{raw}ENROLLMENT_SHA256|{}\n",sha(raw.as_bytes())?))
}
fn parse(p:&Path)->Result<Enrolled,String>{
 let bytes=read(p,2048)?;
 let s=String::from_utf8(bytes).map_err(|_|"ENROLLMENT_NOT_UTF8_HOLD")?;
 if !s.ends_with('\n'){return Err("ENROLLMENT_TRUNCATED_HOLD".into());}
 let lines:Vec<_>=s.lines().collect();
 if lines.len()!=2{return Err("ENROLLMENT_SCHEMA_HOLD".into());}
 let parts:Vec<_>=lines[0].split('|').collect();
 if parts.len()!=10||parts[0]!="SAPPHON292"||parts[1]!="1"||
  parts[4]!="enrollment=SOURCE_OWNED"||parts[5]!="independent_authentication=UNVERIFIED"||
  parts[6]!="admission=DENY"||parts[7]!="recovery_authorized=false"||
  parts[8]!="decision=HOLD"||parts[9]!="watermark=.dlw"{return Err("ENROLLMENT_SCHEMA_HOLD".into());}
 let who=parts[2].strip_prefix("custodian=").ok_or("ENROLLMENT_IDENTITY_HOLD")?;
 let key=parts[3].strip_prefix("public_key_sha256=").ok_or("ENROLLMENT_KEY_HOLD")?;
 if !label(who)||!hex64(key)||body(who,key).trim_end_matches('\n')!=lines[0]{
  return Err("NONCANONICAL_ENROLLMENT_HOLD".into());
 }
 let digest=lines[1].strip_prefix("ENROLLMENT_SHA256|").ok_or("ENROLLMENT_DIGEST_MISSING_HOLD")?;
 if !hex64(digest)||sha(body(who,key).as_bytes())?!=digest{return Err("ENROLLMENT_DIGEST_MISMATCH_HOLD".into());}
 Ok(Enrolled{identity:who.into(),key:key.into(),digest:digest.into()})
}
fn checked(enrollment:&Path,who:&str,key:&Path)->Result<Enrolled,String>{
 let e=parse(enrollment)?;
 if e.identity!=who{return Err("CUSTODIAN_IDENTITY_MISMATCH_HOLD".into());}
 let actual=sha(&read(key,8192)?)?;
 if actual!=e.key{return Err("PINNED_KEY_SUBSTITUTION_HOLD".into());}
 Ok(e)
}
fn verify_291(binary:&Path,receipt:&Path,sig:&Path,key:&Path,anchor:&Path,who:&str,nonce:&str)->Result<String,String>{
 if !hex64(nonce){return Err("CHALLENGE_NONCE_INVALID_HOLD".into());}
 let out=Command::new(binary).arg("verify").arg(receipt).arg(sig).arg(key).arg(anchor).arg(who).arg(nonce).output().map_err(|_|"NATIVE291_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("SIGNED_RECEIPT_REJECTED_HOLD".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"NATIVE291_OUTPUT_ENCODING_HOLD")?;
 if s.len()>2048||s.lines().count()!=1||!s.starts_with("SAPPHON291|1|signature=VALID_ED25519|")||
  !s.contains("|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|")||
  !s.contains(&format!("|custodian={who}|challenge={nonce}|")){return Err("NATIVE291_OUTPUT_UNTRUSTED_HOLD".into());}
 Ok(s)
}
fn claim_head(s:&str)->Result<String,String>{
 let mut vals=s.trim_end_matches('\n').split('|').filter_map(|f|f.strip_prefix("anchor_head="));
 let h=vals.next().ok_or("ANCHOR_HEAD_MISSING_HOLD")?;
 if vals.next().is_some()||!hex64(h){return Err("ANCHOR_HEAD_SCHEMA_HOLD".into());}
 Ok(h.into())
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("enroll"),5)=>{
   if a[4]!="stdout"{return Err("ENROLL_STDOUT_ONLY_HOLD".into());}
   Ok(create(&a[2],Path::new(&a[3]))?.trim_end_matches('\n').into())
  },
  (Some("verify"),10)=>{
   let e=checked(Path::new(&a[2]),&a[3],Path::new(&a[4]))?;
   let proof=verify_291(Path::new(&a[9]),Path::new(&a[5]),Path::new(&a[6]),Path::new(&a[4]),Path::new(&a[7]),&a[3],&a[8])?;
   Ok(format!("SAPPHON292|1|verification=PINNED_KEY_SIGNATURE_VALID|custodian={}|enrollment_sha256={}|challenge={}|anchor_head={}|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",e.identity,e.digest,&a[8],claim_head(&proof)?))
  },
  (Some("continuity"),14)=>{
   // continuity enroll who key receiptA sigA anchorA nonceA receiptB sigB anchorB nonceB rust291
   let e=checked(Path::new(&a[2]),&a[3],Path::new(&a[4]))?;
   let (na,nb)=(&a[8],&a[12]);
   if na==nb{return Err("REPLAYED_CROSS_SESSION_CHALLENGE_HOLD".into());}
   let x=verify_291(Path::new(&a[13]),Path::new(&a[5]),Path::new(&a[6]),Path::new(&a[4]),Path::new(&a[7]),&a[3],na)?;
   let y=verify_291(Path::new(&a[13]),Path::new(&a[9]),Path::new(&a[10]),Path::new(&a[4]),Path::new(&a[11]),&a[3],nb)?;
   let ha=claim_head(&x)?;let hb=claim_head(&y)?;
   Ok(format!("SAPPHON292|1|continuity={}|custodian={}|enrollment_sha256={}|challenge_a={na}|challenge_b={nb}|anchor_a_head={ha}|anchor_b_head={hb}|global_replay_register=NOT_ESTABLISHED|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",if ha==hb{"SAME_ANCHOR_SOURCE_OWNED_HOLD"}else{"DIVERGENT_ANCHORS_RETAIN_BOTH_HOLD"},e.identity,e.digest))
  },
  (Some("compare-enroll"),4)=>{
   let x=parse(Path::new(&a[2]))?;let y=parse(Path::new(&a[3]))?;
   let result=if x.identity==y.identity&&x.key!=y.key{"SAME_IDENTITY_DIFFERENT_KEYS_HOLD"}
    else if x.identity==y.identity{"SOURCE_OWNED_PIN_AGREEMENT_HOLD"}
    else{"DIFFERENT_CUSTODIANS_UNVERIFIED_HOLD"};
   Ok(format!("SAPPHON292|1|comparison={result}|enrollment_a_sha256={}|enrollment_b_sha256={}|both_retained=true|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",x.digest,y.digest))
  },
  _=>Err("USAGE enroll <custodian> <pubkey> stdout | verify <enrollment> <custodian> <pubkey> <receipt> <sig> <anchor> <challenge_hex64> <rust291> | continuity <enrollment> <custodian> <pubkey> <receiptA> <sigA> <anchorA> <nonceA> <receiptB> <sigB> <anchorB> <nonceB> <rust291> | compare-enroll <enrollA> <enrollB>".into())
 }
}
fn main(){let a:Vec<String>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn exact_hash(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn unsafe_label_rejected(){assert!(!label("../evil"));assert!(label("custodian_A"));}
 #[test]fn body_has_hold(){assert!(body("x",&"a".repeat(64)).contains("|recovery_authorized=false|decision=HOLD|"));}
 #[test]fn invalid_command_fails(){assert!(operate(&["bin".into(),"unknown".into()]).is_err());}
}
