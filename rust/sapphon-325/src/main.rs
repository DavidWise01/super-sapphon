//! SAPPHON-325: genuine Ed25519 issuer-signed challenges drive SAPPHON-324
//! minority observations, but issuer independence and protected pins are UNVERIFIED.
//! All success remains admission=DENY, winner=NONE, recovery=false, HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut c=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 c.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_INPUT_HOLD")?;
 let o=c.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let txt=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=txt.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=vec![];File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>limit{return Err("FILE_RACE_HOLD".into());}Ok(b)
}
fn challenge(key:&Path,freeze:&Path,head:&str,nonce:&str)->Result<String,String>{
 if !h64(head)||!h64(nonce){return Err("HEAD_OR_NONCE_FORMAT_HOLD".into());}
 let k=sha(&read(key,8192)?)?;let f=sha(&read(freeze,2048)?)?;
 let body=format!("SAPPHON325ISSUER|1|challenge={nonce}|expected_minor_history_head={head}|issuer_public_key_sha256={k}|frozen_minority_sha256={f}|issuer_independence=UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 Ok(format!("{body}CHALLENGE_SHA256|{}\n",sha(body.as_bytes())?))
}
fn head324(bin:&Path,dir:&Path)->Result<String,String>{
 let o=Command::new(bin).arg("audit").arg(dir).output().map_err(|_|"NATIVE324_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE324_AUDIT_REJECTED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"NATIVE324_UTF8_HOLD")?;
 if s.lines().count()!=1||!s.starts_with("SAPPHON324|1|audit=VALID_SOURCE_OWNED|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|s.contains(x)){
  return Err("NATIVE324_AUDIT_SECURITY_HOLD".into());
 }
 let h=s.trim().split('|').find_map(|x|x.strip_prefix("head=")).ok_or("NATIVE324_HEAD_MISSING_HOLD")?;
 if !h64(h){return Err("NATIVE324_HEAD_INVALID_HOLD".into());}Ok(h.into())
}
fn accept(a:&[String])->Result<String,String>{
 // accept <b324> <registry> <expected_head> <issuer_pub> <pinned_issuer_hash>
 // <freeze323> <pinned_freeze_hash> <nonce> <signed_challenge> <signature>
 // <b323> <original_cpC> <original_refC> <b322> <b320> <b319>
 // <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB>
 // <cpC> <refC> <dirC> <tipC>
 if ![&a[4],&a[6],&a[8],&a[9]].iter().all(|x|h64(x)){return Err("PIN_HEAD_NONCE_FORMAT_HOLD".into());}
 if head324(Path::new(&a[2]),Path::new(&a[3]))?!=a[4]{return Err("PINNED_MINOR_HIGHWATER_STALE_HOLD".into());}
 let pubkey=Path::new(&a[5]);let freeze=Path::new(&a[7]);
 let k=sha(&read(pubkey,8192)?)?;
 if k!=a[6]{return Err("ISSUER_PUBLIC_KEY_PIN_REPLACED_HOLD".into());}
 let frozen=sha(&read(freeze,2048)?)?;
 if frozen!=a[8]{return Err("MINORITY_FREEZE_PIN_REPLACED_HOLD".into());}
 let canonical=challenge(pubkey,freeze,&a[4],&a[9])?;
 if read(Path::new(&a[10]),2048)?!=canonical.as_bytes(){return Err("SIGNED_CHALLENGE_BYTES_OR_ANCESTRY_MISMATCH_HOLD".into());}
 if read(Path::new(&a[11]),64)?.len()!=64{return Err("ISSUER_SIGNATURE_SIZE_HOLD".into());}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"]).arg(pubkey).arg("-in").arg(&a[10]).arg("-sigfile").arg(&a[11]).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("ISSUER_ED25519_SIGNATURE_INVALID_HOLD".into());}
 // SAPPHON324 owns replay persistence/serialization, and itself rechecks freeze and ancestry.
 let o=Command::new(&a[2]).arg("observe").arg(&a[3]).arg(&a[4]).arg(&a[8]).arg(&a[9])
  .arg(&a[12]).arg(&a[7]).args(&a[13..29]).output().map_err(|_|"NATIVE324_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE324_CHALLENGE_REPLAY_OR_ANCESTRY_REJECTED_HOLD".into());}
 let response=String::from_utf8(o.stdout).map_err(|_|"NATIVE324_OUTPUT_UTF8_HOLD")?;
 if response.lines().count()!=1||!response.starts_with("SAPPHON324|1|record=FROZEN_MINORITY_CHALLENGE_RETAINED_HOLD|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|response.contains(x)){
  return Err("NATIVE324_OUTPUT_SECURITY_HOLD".into());
 }
 let recorded=response.trim().split('|').find_map(|x|x.strip_prefix("challenge="));
 if recorded!=Some(a[9].as_str()){return Err("RECORDED_NONCE_MISMATCH_HOLD".into());}
 Ok(format!("SAPPHON325|1|record=ISSUER_SIGNED_CHALLENGE_CONSUMED_SOURCE_OWNED|issuer_key_sha256={k}|minority_sha256={frozen}|challenge={}|issuer_independence=UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",a[9]))
}
fn run(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("issue"),7) if a[6]=="stdout"=>
   Ok(challenge(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5])?.trim_end().into()),
  (Some("accept"),29)=>accept(a),
  _=>Err("USAGE issue <issuer_pub> <freeze323> <expected_minor_head> <nonce64> stdout | accept <native324> <registry324> <expected_head> <issuer_pub> <pinned_issuer_key_sha256> <freeze323> <pinned_freeze_sha256> <nonce64> <challenge_file> <signature_file> <native323> <original_cpC> <original_refC> <native322> <native320> <native319> <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB> <cpC> <refC> <dirC> <tipC>".into())
 }
}
fn main(){let args:Vec<_>=env::args().collect();match run(&args){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn known_hash(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn nonce_shape(){assert!(h64(&"b".repeat(64)));assert!(!h64("b"));}
}
