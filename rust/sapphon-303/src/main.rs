//! SAPPHON-303 — signed challenge receipts for caller-retained highwater.
//! A locally enrolled signer cannot certify external independence. All gates HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|x|x.is_ascii_hexdigit()&&!x.is_ascii_uppercase())}
fn label(s:&str)->bool{!s.is_empty()&&s.len()<=48&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn hash(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let v=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(v){return Err("SHA_FORMAT_HOLD".into());}Ok(v.into())
}
fn read(p:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err("FILE_TYPE_OR_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(max+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>max{return Err("FILE_OVERSIZE_HOLD".into());}Ok(b)
}
fn record(body:&str,tag:&str)->Result<String,String>{Ok(format!("{body}{tag}|{}\n",hash(body.as_bytes())?))}
fn enrollment(controller:&str,key:&Path)->Result<String,String>{
 if !label(controller){return Err("CONTROLLER_FORMAT_HOLD".into());}
 let key_hash=hash(&read(key,8192)?)?;
 let body=format!("SAPPHON303ENROLL|1|controller={controller}|public_key_sha256={key_hash}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|admission=DENY|decision=HOLD|watermark=.dlw\n");
 record(&body,"ENROLL_SHA256")
}
fn parse_enroll(path:&Path,key:&Path)->Result<(String,String),String>{
 let s=String::from_utf8(read(path,2048)?).map_err(|_|"ENROLL_UTF8_HOLD")?;
 if s.lines().count()!=2||!s.ends_with('\n'){return Err("ENROLL_LINES_HOLD".into());}
 let first=s.lines().next().ok_or("ENROLL_MISSING_HOLD")?;
 let controller=first.split('|').find_map(|x|x.strip_prefix("controller=")).ok_or("ENROLL_CONTROLLER_HOLD")?;
 let expected=enrollment(controller,key)?;
 if s!=expected{return Err("ENROLL_PIN_OR_DIGEST_MISMATCH_HOLD".into());}
 Ok((controller.into(),hash(s.as_bytes())?))
}
fn challenge(pin:&Path,enroll:&Path,key:&Path,nonce:&str)->Result<String,String>{
 if !hex(nonce){return Err("CHALLENGE_NONCE_HOLD".into());}
 let (controller,enroll_hash)=parse_enroll(enroll,key)?;
 let pin_hash=hash(&read(pin,2048)?)?;
 let body=format!("SAPPHON303CHALLENGE|1|controller={controller}|challenge={nonce}|pin_sha256={pin_hash}|enrollment_file_sha256={enroll_hash}|purpose=HIGHWATER_ATTESTATION|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 record(&body,"CHALLENGE_SHA256")
}
fn sig_verify(challenge:&Path,sig:&Path,key:&Path)->Result<(),String>{
 let sigbytes=read(sig,64)?;
 if sigbytes.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into());}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"]).arg(key).arg("-in").arg(challenge).arg("-sigfile").arg(sig).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("SIGNATURE_REJECTED_HOLD".into());}Ok(())
}
fn native302(bin302:&Path,args:&[String])->Result<(),String>{
 let o=Command::new(bin302).arg("verify").args(args).output().map_err(|_|"NATIVE302_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("HIGHWATER_CHANGED_OR_UNVERIFIED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"NATIVE302_UTF8_HOLD")?;
 if s.lines().count()!=1||!s.starts_with("SAPPHON302|1|verification=EXACT_CALLER_PINNED_HIGHWATER|")||
 !s.contains("|independent_custody=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|"){
  return Err("NATIVE302_SECURITY_SCHEMA_HOLD".into());
 }Ok(())
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("enroll"),5)=>{
   if a[4]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   Ok(enrollment(&a[2],Path::new(&a[3]))?.trim_end().into())
  },
  (Some("challenge"),7)=>{
   if a[6]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   Ok(challenge(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),&a[5])?.trim_end().into())
  },
  (Some("verify"),19)=>{
   // challenge sig pin enroll pub rust302 rust300 rust299 rust298 A anchorA B anchorB C anchorC nonce custodyNonce
   let actual=challenge(Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),&a[18])?;
   if read(Path::new(&a[2]),2048)?!=actual.as_bytes(){return Err("SIGNED_CHALLENGE_BINDING_OR_REPLAY_HOLD".into());}
   sig_verify(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[6]))?;
   let args=vec![a[4].clone(),a[8].clone(),a[9].clone(),a[10].clone(),a[11].clone(),a[12].clone(),a[13].clone(),a[14].clone(),a[15].clone(),a[16].clone(),a[17].clone()];
   native302(Path::new(&a[7]),&args)?;
   let (controller,_)=parse_enroll(Path::new(&a[5]),Path::new(&a[6]))?;
   Ok(format!("SAPPHON303|1|signature=VALID_ED25519|highwater=EXACT_CALLER_PINNED|controller_claim={controller}|challenge={}|challenge_sha256={}|pin_sha256={}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",a[18],hash(&read(Path::new(&a[2]),2048)?)?,hash(&read(Path::new(&a[4]),2048)?)?))
  },
  _=>Err("USAGE enroll <controller> <pub> stdout | challenge <pin> <enroll> <pub> <custodyNonce> stdout | verify <chall> <sig> <pin> <enroll> <pub> <rust302> <rust300> <rust299> <rust298> <A> <anchorA> <B> <anchorB> <C> <anchorC> <pinNonce> <custodyNonce>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha256_known(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn nonce_reject(){assert!(!hex("short"));assert!(hex(&"a".repeat(64)));}
 #[test]fn controller_reject(){assert!(!label("../bad"));assert!(label("lab_A"));}
 #[test]fn invalid_args(){assert!(operate(&["x".into(),"verify".into()]).is_err());}
}
