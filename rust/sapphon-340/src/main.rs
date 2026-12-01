//! SAPPHON-340: caller-retained C-minority survival across three-copy sessions.
//! Exact historical ancestry is verified by native SAPPHON-338 and SAPPHON-339, never a quorum.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(data:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(data).map_err(|_|"SHA_INPUT_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=vec![];File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_RACE_HOLD".into());}Ok(b)
}
fn field<'a>(t:&'a str,k:&str)->Option<&'a str>{let q=format!("{k}=");t.split('|').find_map(|x|x.strip_prefix(&q))}
fn checkpoint_nonce(cp:&Path)->Result<String,String>{
 let b=read(cp,2048)?;
 let text=std::str::from_utf8(&b).map_err(|_|"CP_UTF8_HOLD")?;
 if text.lines().count()!=2||!text.ends_with('\n'){return Err("CP_LINES_HOLD".into());}
 let v=field(text.lines().next().unwrap_or(""),"session_challenge").ok_or("CP_NONCE_MISSING_HOLD")?;
 if !h64(v){return Err("CP_NONCE_FORMAT_HOLD".into());}Ok(v.into())
}
fn freeze(cp:&Path,pin:&Path,nonce:&str)->Result<String,String>{
 if !h64(nonce){return Err("SESSION_CHALLENGE_INVALID_HOLD".into());}
 let c=read(cp,2048)?;let p=read(pin,2048)?;
 let cp_hash=sha(&c)?;let pin_hash=sha(&p)?;
 let body=format!("SAPPHON340FREEZE|1|minority=C|checkpoint_sha256={cp_hash}|reference_sha256={pin_hash}|session_challenge={nonce}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 Ok(format!("{body}FREEZE_SHA256|{}\n",sha(body.as_bytes())?))
}
fn compare(a:&[String])->Result<String,String>{
 // compare <freeze340> <frozen_cpC> <frozen_refC> <b339> <b338> <b337>
 //         <cpA> <pinA> <dirA> <tipA> <cpB> <pinB> <dirB> <tipB> <cpC> <pinC> <dirC> <tipC>
 let freeze_bytes=read(Path::new(&a[2]),2048)?;
 let frozen_cp=Path::new(&a[3]);let frozen_pin=Path::new(&a[4]);
 let freeze_nonce=checkpoint_nonce(frozen_cp)?;
 if freeze_bytes!=freeze(frozen_cp,frozen_pin,&freeze_nonce)?.as_bytes(){return Err("FROZEN_SIGNED_MINORITY_C_REFERENCE_REPLACED_HOLD".into());}
 let proof=Command::new(&a[5]).arg("triangulate").args(&a[6..20]).output().map_err(|_|"NATIVE339_UNAVAILABLE_HOLD")?;
 if !proof.status.success(){return Err("NATIVE339_THREE_COPY_REJECTED_HOLD".into());}
 let t=String::from_utf8(proof.stdout).map_err(|_|"NATIVE339_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.starts_with("SAPPHON339|1|classification=")||
 !["|independently_authenticated_copies=0|","|majority_is_quorum=false|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|t.contains(v)){return Err("NATIVE339_SECURITY_REJECTED_HOLD".into());}
 // Independently recheck original C frozen SAPPHON-338 prefix against CURRENT C's SAPPHON-337 audited archive/tip.
 let c=Command::new(&a[6]).arg("verify").arg(frozen_cp).arg(&a[7]).arg(&a[18]).arg(&a[19]).arg(&freeze_nonce)
  .output().map_err(|_|"NATIVE338_UNAVAILABLE_HOLD")?;
 if !c.status.success(){return Err("FROZEN_SIGNED_MINORITY_C_ANCESTRY_REPLACED_HOLD".into());}
 let ct=String::from_utf8(c.stdout).map_err(|_|"NATIVE338_UTF8_HOLD")?;
 if ct.lines().count()!=1||!ct.starts_with("SAPPHON338|1|verification=")||
 !["|historical_prefix=EXACT_SOURCE_OWNED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|ct.contains(v)){
  return Err("NATIVE338_C_PREFIX_UNTRUSTED_HOLD".into());
 }
 let class=field(&t,"classification").ok_or("TRIANGULATION_CLASS_MISSING_HOLD")?;
 let c_class=field(&ct,"verification").ok_or("MINORITY_CLASS_MISSING_HOLD")?;
 if !["EXACT_SIGNED_CHALLENGE_HISTORY_HOLD","APPEND_ONLY_SIGNED_CHALLENGE_EXTENSION_HOLD"].contains(&c_class){
  return Err("FROZEN_SIGNED_MINORITY_CLASS_UNTRUSTED_HOLD".into());
 }
 let cp_before=read(frozen_cp,2048)?;let pin_before=read(frozen_pin,2048)?;
 if freeze_bytes!=freeze(frozen_cp,frozen_pin,&freeze_nonce)?.as_bytes()||
    cp_before!=read(frozen_cp,2048)?||pin_before!=read(frozen_pin,2048)?{
  return Err("FROZEN_SIGNED_MINORITY_CHANGED_DURING_ASSESS_HOLD".into());
 }
 Ok(format!("SAPPHON340|1|assessment=FROZEN_SIGNED_MINORITY_C_SURVIVES_HOLD|three_copy_class={class}|minority_prefix={c_class}|frozen_minor_checkpoint_sha256={}|frozen_minor_reference_sha256={}|source_owned_copies=3|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",sha(&cp_before)?,sha(&pin_before)?))
}
fn run(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("freeze"),6) if a[5]=="stdout"=>{
   Ok(freeze(Path::new(&a[2]),Path::new(&a[3]),&a[4])?.trim_end().into())
  },
  (Some("assess"),20)=>compare(a),
  _=>Err("USAGE freeze <frozen_checkpointC> <frozen_refC> <nonce64> stdout | assess <freeze340> <frozen_checkpointC> <frozen_refC> <rust339> <rust338> <rust337> <cpA> <pinA> <dirA> <tipA> <cpB> <pinB> <dirB> <tipB> <cpC> <pinC> <dirC> <tipC>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(t)=>println!("{t}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn format(){assert!(h64(&"a".repeat(64)));assert!(!h64("a"));}
}
