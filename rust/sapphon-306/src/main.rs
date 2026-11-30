//! SAPPHON-306: detached signed custody receipts over exact issuance checkpoints.
//! Source-owned keys and claims are never counted as independently authenticated.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn name(s:&str)->bool{!s.is_empty()&&s.len()<=48&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn file(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_OR_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_RACE_HOLD".into());}Ok(b)
}
fn receipt(cp:&Path,key:&Path,who:&str,challenge:&str)->Result<String,String>{
 if !name(who)||!hex(challenge){return Err("RECEIPT_ARGUMENTS_HOLD".into());}
 let cp_hash=sha(&file(cp,2048)?)?;
 let key_hash=sha(&file(key,8192)?)?;
 let body=format!("SAPPHON306RECEIPT|1|controller={who}|challenge={challenge}|checkpoint_sha256={cp_hash}|public_key_sha256={key_hash}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 Ok(format!("{body}RECEIPT_SHA256|{}\n",sha(body.as_bytes())?))
}
fn check_receipt(cp:&Path,rec:&Path,sig:&Path,key:&Path,challenge:&str)->Result<(String,String,String),String>{
 let text=String::from_utf8(file(rec,2048)?).map_err(|_|"RECEIPT_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=2{return Err("RECEIPT_LINES_HOLD".into());}
 let line=text.lines().next().ok_or("RECEIPT_MISSING_HOLD")?;
 let parts:Vec<_>=line.split('|').collect();
 if parts.len()!=13||parts[0]!="SAPPHON306RECEIPT"||parts[1]!="1"{return Err("RECEIPT_SCHEMA_HOLD".into());}
 let who=parts[2].strip_prefix("controller=").ok_or("RECEIPT_IDENTITY_HOLD")?;
 if text!=receipt(cp,key,who,challenge)?{return Err("RECEIPT_PIN_NONCE_OR_DIGEST_MISMATCH_HOLD".into());}
 let signature=file(sig,64)?;
 if signature.len()!=64{return Err("SIGNATURE_SIZE_HOLD".into());}
 let out=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"]).arg(key).arg("-in").arg(rec).arg("-sigfile").arg(sig).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("SIGNATURE_INVALID_HOLD".into());}
 Ok((who.into(),sha(&file(key,8192)?)?,sha(&file(cp,2048)?)?))
}
fn verify305(bin305:&Path,bin304:&Path,reg:&Path,anchor:&Path,cp:&Path)->Result<(String,String),String>{
 let s=String::from_utf8(file(cp,2048)?).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 let nonce=s.lines().next().and_then(|line|line.split('|').find_map(|v|v.strip_prefix("challenge="))).ok_or("CHECKPOINT_NONCE_HOLD")?;
 if !hex(nonce){return Err("CHECKPOINT_NONCE_FORMAT_HOLD".into());}
 let out=Command::new(bin305).arg("verify").arg(cp).arg(bin304).arg(reg).arg(anchor).arg(nonce).output().map_err(|_|"NATIVE305_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE305_CHECKPOINT_REJECTED_HOLD".into());}
 let t=String::from_utf8(out.stdout).map_err(|_|"NATIVE305_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.starts_with("SAPPHON305|1|verification=")||
 !["|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|t.contains(v)){
  return Err("NATIVE305_UNTRUSTED_HOLD".into());
 }
 let kind=t.split('|').find_map(|x|x.strip_prefix("verification=")).ok_or("NATIVE305_KIND_HOLD")?;
 if !["EXACT_PINNED_ISSUANCE_HOLD","VALID_APPEND_ONLY_EXTENSION_HOLD"].contains(&kind){
  return Err("NATIVE305_UNSAFE_KIND_HOLD".into());
 }
 Ok((kind.into(),nonce.into()))
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("receipt"),7)=>{
   if a[6]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   Ok(receipt(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5])?.trim_end().into())
  },
  (Some("compare"),15)=>{
   // compare <305> <304> <reg> <tip> <cpA> <recA> <sigA> <pubA> <cpB> <recB> <sigB> <pubB> <challenge>
   if !hex(&a[14]){return Err("CHALLENGE_MALFORMED_HOLD".into());}
   let first=check_receipt(Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),Path::new(&a[9]),&a[14])?;
   let second=check_receipt(Path::new(&a[10]),Path::new(&a[11]),Path::new(&a[12]),Path::new(&a[13]),&a[14])?;
   let a305=verify305(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]))?;
   let b305=verify305(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[10]))?;
   let class=if first.2!=second.2{"DISTINCT_VALID_CHECKPOINT_LINEAGES_HOLD"}
    else if first.1==second.1{"SHARED_SIGNING_KEY_NO_INDEPENDENCE_HOLD"}
    else if first.0==second.0{"SAME_CONTROLLER_LABEL_NO_INDEPENDENCE_HOLD"}
    else{"MATCHED_CROSS_CONTROLLER_CLAIMS_UNVERIFIED_HOLD"};
   Ok(format!("SAPPHON306|1|classification={class}|controller_a={}|controller_b={}|public_key_a_sha256={}|public_key_b_sha256={}|checkpoint_a_sha256={}|checkpoint_b_sha256={}|lineage_a={}|lineage_b={}|challenge={}|signed_receipts=VALID_TWO_SOURCE_OWNED|both_retained=true|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",first.0,second.0,first.1,second.1,first.2,second.2,a305.0,b305.0,a[14]))
  },
  _=>Err("USAGE receipt <checkpoint> <pub> <controller> <challenge64> stdout | compare <rust305> <rust304> <registry> <tip-anchor> <checkpointA> <receiptA> <signatureA> <pubA> <checkpointB> <receiptB> <signatureB> <pubB> <challenge64>".into())
 }
}
fn main(){let args:Vec<_>=env::args().collect();match operate(&args){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn identity_gate(){assert!(!name("../shared"));assert!(name("custodian-A"));}
 #[test]fn nonce_gate(){assert!(hex(&"f".repeat(64)));assert!(!hex("short"));}
}
