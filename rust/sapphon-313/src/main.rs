//! SAPPHON-313: detached Ed25519 custody receipt, caller-pinned verification key
//! and fresh caller challenge. Cryptographic validity does NOT verify custody independence.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_OR_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(b)
}
fn envelope(snapshot:&Path,freeze:&Path,key:&Path,nonce:&str)->Result<String,String>{
 if !hex(nonce){return Err("CHALLENGE_NONCE_HOLD".into());}
 let snap=sha(&read(snapshot,4096)?)?;
 let frozen=sha(&read(freeze,4096)?)?;
 let keyhash=sha(&read(key,8192)?)?;
 let b=format!("SAPPHON313REF|1|challenge={nonce}|minority_snapshot_sha256={snap}|frozen_manifest_sha256={frozen}|public_key_sha256={keyhash}|claim=SEPARATE_CUSTODY_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 Ok(format!("{b}REF_SHA256|{}\n",sha(b.as_bytes())?))
}
fn verify_native(a:&[String])->Result<String,String>{
 let o=Command::new(&a[9]).arg("compare").arg(&a[6]).args(&a[10..13]).arg(&a[7]).args(&a[13..22])
  .output().map_err(|_|"NATIVE312_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE312_CONTINUITY_REJECTED_HOLD".into());}
 let t=String::from_utf8(o.stdout).map_err(|_|"NATIVE312_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.starts_with("SAPPHON312|1|classification=FROZEN_MINORITY_CONTINUES_HOLD|")||
 !["|minority_head_unchanged=true|","|minority_checkpoint_unchanged=true|","|minority_tip_unchanged=true|","|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|t.contains(v)){
  return Err("NATIVE312_MINORITY_NOT_CONTINUOUS_HOLD".into());
 }
 Ok(t)
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("receipt"),7)=>{
   if a[6]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   Ok(envelope(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),&a[5])?.trim_end_matches('\n').into())
  },
  (Some("verify"),22)=>{
   if !hex(&a[5]){return Err("TRUST_ANCHOR_FORMAT_HOLD".into());}
   let keyhash=sha(&read(Path::new(&a[4]),8192)?)?;
   if keyhash!=a[5]{return Err("PINNED_PUBLIC_KEY_REPLACED_HOLD".into());}
   let expected=envelope(Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[4]),&a[8])?;
   if read(Path::new(&a[2]),2048)?!=expected.as_bytes(){return Err("RECEIPT_CHALLENGE_OR_REFERENCE_MISMATCH_HOLD".into());}
   let sig=read(Path::new(&a[3]),64)?;
   if sig.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into());}
   let o=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"]).arg(&a[4]).arg("-in").arg(&a[2]).arg("-sigfile").arg(&a[3]).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
   if !o.status.success(){return Err("SIGNATURE_INVALID_HOLD".into());}
   let proof=verify_native(a)?;
   let classification=proof.split('|').find_map(|v|v.strip_prefix("classification=")).ok_or("NATIVE312_CLASS_MISSING_HOLD")?;
   Ok(format!("SAPPHON313|1|signature=VALID_ED25519|continuity={classification}|reference=EXACT_SIGNED_SOURCE_OWNED|challenge={}|public_key_sha256={keyhash}|receipt_sha256={}|independent_custody=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",a[8],sha(expected.as_bytes())?))
  },
  _=>Err("USAGE receipt <snapshot> <freeze> <pub> <nonce64> stdout | verify <receipt> <signature> <pub> <expected_pub_sha256> <snapshot> <freeze> <nonce64> <rust312> <rust311> <rust308> <rust307> <A> <tipA> <cpA> <B> <tipB> <cpB> <C> <tipC> <cpC>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn nonce_reject(){assert!(!hex("no"));assert!(hex(&"a".repeat(64)));}
 #[test]fn bad_args(){assert!(operate(&["x".into(),"verify".into()]).is_err());}
}
