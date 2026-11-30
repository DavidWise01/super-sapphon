//! SAPPHON-318: two signed source-owned custody claims over an exact dual-ledger freeze.
//! Neither two keys nor two controller names prove independent custody. ALWAYS HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn label(s:&str)->bool{!s.is_empty()&&s.len()<=48&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn sha(data:&[u8])->Result<String,String>{
 let mut child=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 child.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(data).map_err(|_|"SHA_INPUT_HOLD")?;
 let out=child.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !out.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let digest=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(digest){return Err("SHA_FORMAT_HOLD".into());}Ok(digest.into())
}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut bytes=vec![];File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut bytes).map_err(|_|"FILE_READ_HOLD")?;
 if bytes.len() as u64>cap{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(bytes)
}
fn receipt(freeze:&Path,pubkey:&Path,controller:&str,nonce:&str)->Result<String,String>{
 if !label(controller){return Err("CONTROLLER_LABEL_INVALID_HOLD".into());}
 if !hex(nonce){return Err("CHALLENGE_FORMAT_HOLD".into());}
 let fh=sha(&read(freeze,2048)?)?;
 let kh=sha(&read(pubkey,8192)?)?;
 let body=format!("SAPPHON318RECEIPT|1|controller={controller}|challenge={nonce}|frozen_dual_ledger_sha256={fh}|public_key_sha256={kh}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 Ok(format!("{body}RECEIPT_SHA256|{}\n",sha(body.as_bytes())?))
}
fn controller_from(input:&[u8])->Result<String,String>{
 let s=std::str::from_utf8(input).map_err(|_|"RECEIPT_UTF8_HOLD")?;
 if s.lines().count()!=2||!s.ends_with('\n'){return Err("RECEIPT_CANONICAL_LINES_HOLD".into());}
 let first=s.lines().next().ok_or("RECEIPT_EMPTY_HOLD")?;
 if !first.starts_with("SAPPHON318RECEIPT|1|controller="){return Err("RECEIPT_SCHEMA_HOLD".into());}
 let controller=first.split('|').find_map(|x|x.strip_prefix("controller=")).ok_or("CONTROLLER_LABEL_MISSING_HOLD")?;
 if !label(controller){return Err("CONTROLLER_LABEL_INVALID_HOLD".into());}Ok(controller.into())
}
struct Signed{controller:String,key:String,receipt:String}
fn signed(freeze:&Path,nonce:&str,receipt_file:&Path,sig_file:&Path,pubkey:&Path,pinned:&str)->Result<Signed,String>{
 if !hex(pinned){return Err("PINNED_KEY_HASH_FORMAT_HOLD".into());}
 let k=sha(&read(pubkey,8192)?)?;
 if k!=pinned{return Err("PINNED_KEY_REPLACED_HOLD".into());}
 let bytes=read(receipt_file,2048)?;
 let controller=controller_from(&bytes)?;
 let canonical=receipt(freeze,pubkey,&controller,nonce)?;
 if bytes!=canonical.as_bytes(){return Err("RECEIPT_CHALLENGE_OR_FREEZE_MISMATCH_HOLD".into());}
 let sig=read(sig_file,64)?;
 if sig.len()!=64{return Err("SIGNATURE_SIZE_HOLD".into());}
 let check=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"]).arg(pubkey).arg("-in").arg(receipt_file).arg("-sigfile").arg(sig_file).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !check.status.success(){return Err("ED25519_SIGNATURE_INVALID_HOLD".into());}
 Ok(Signed{controller,key:k,receipt:sha(&bytes)?})
}
fn native317(bin:&Path,freeze:&Path,rot_bin:&Path,rot_dir:&Path,rot_tip:&Path,ch_bin:&Path,ch_dir:&Path,ch_tip:&Path,nonce:&str)->Result<String,String>{
 let output=Command::new(bin).arg("verify").args([freeze,rot_bin,rot_dir,rot_tip,ch_bin,ch_dir,ch_tip]).arg(nonce).output().map_err(|_|"NATIVE317_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("NATIVE317_DUAL_LEDGER_ANCESTRY_REJECTED_HOLD".into());}
 let s=String::from_utf8(output.stdout).map_err(|_|"NATIVE317_UTF8_HOLD")?;
 if s.lines().count()!=1||!s.starts_with("SAPPHON317|1|verification=")||
 !["|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|s.contains(v)){return Err("NATIVE317_SECURITY_FIELDS_HOLD".into());}
 let kind=s.split('|').find_map(|x|x.strip_prefix("verification=")).ok_or("NATIVE317_CLASS_MISSING_HOLD")?;
 if !["EXACT_DUAL_HIGHWATER_HOLD","DUAL_APPEND_ONLY_EXTENSION_HOLD"].contains(&kind){return Err("NATIVE317_CLASS_INVALID_HOLD".into());}
 Ok(kind.into())
}
fn operation(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("receipt"),7) if a[6]=="stdout"=>{
   Ok(receipt(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5])?.trim_end().into())
  },
  (Some("compare"),19)=>{
   // compare <317> <freeze> <315> <rotation> <rotation_tip> <316> <challenges> <challenge_tip> <nonce> <receiptA> <sigA> <pubA> <pinA> <receiptB> <sigB> <pubB> <pinB>
   if !hex(&a[10]){return Err("CHALLENGE_FORMAT_HOLD".into());}
   let frozen_before=read(Path::new(&a[3]),2048)?;
   let ancestry=native317(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),Path::new(&a[9]),&a[10])?;
   let first=signed(Path::new(&a[3]),&a[10],Path::new(&a[11]),Path::new(&a[12]),Path::new(&a[13]),&a[14])?;
   let second=signed(Path::new(&a[3]),&a[10],Path::new(&a[15]),Path::new(&a[16]),Path::new(&a[17]),&a[18])?;
   if read(Path::new(&a[3]),2048)?!=frozen_before{return Err("FREEZE_CHANGED_DURING_COMPARISON_HOLD".into());}
   let repeat=native317(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),Path::new(&a[9]),&a[10])?;
   if ancestry!=repeat{return Err("ANCESTRY_CHANGED_DURING_COMPARISON_HOLD".into());}
   let class=if first.key==second.key{"SHARED_SIGNING_KEY_NO_INDEPENDENCE_HOLD"}
   else if first.controller==second.controller{"DUPLICATE_CONTROLLER_LABEL_NO_INDEPENDENCE_HOLD"}
   else{"TWO_VALID_SOURCE_OWNED_SIGNATURES_UNVERIFIED_HOLD"};
   Ok(format!("SAPPHON318|1|classification={class}|dual_ledger_ancestry={ancestry}|challenge={}|frozen_dual_ledger_sha256={}|controller_a={}|controller_b={}|public_key_a_sha256={}|public_key_b_sha256={}|receipt_a_sha256={}|receipt_b_sha256={}|signatures=VALID_ED25519_TWO|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",a[10],sha(&frozen_before)?,first.controller,second.controller,first.key,second.key,first.receipt,second.receipt))
  },
  _=>Err("USAGE receipt <dual_freeze> <public_key> <controller> <nonce64> stdout | compare <rust317> <dual_freeze> <rust315> <rotation_registry> <rotation_tip> <rust316> <challenge_registry> <challenge_tip> <nonce64> <receiptA> <sigA> <pubA> <pinA> <receiptB> <sigB> <pubB> <pinB>".into())
 }
}
fn main(){let args:Vec<_>=env::args().collect();match operation(&args){Ok(t)=>println!("{t}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_known(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn labels(){assert!(label("Controller_A"));assert!(!label("../fake"));}
 #[test]fn nonce_format(){assert!(hex(&"c".repeat(64)));assert!(!hex("c"));}
 #[test]fn usage_reject(){assert!(operation(&["x".into(),"compare".into()]).is_err());}
}
