//! SAPPHON-326: Ed25519 issuer key-generation proof envelope over native 315 and 325.
//! Source-owned custody is NOT authenticated independent custody. Recovery always HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(data:&[u8])->Result<String,String>{
 let mut c=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 c.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(data).map_err(|_|"SHA_INPUT_HOLD")?;
 let out=c.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !out.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let t=String::from_utf8(out.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,max:u64)->Result<Vec<u8>,String>{
 let meta=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !meta.is_file()||meta.file_type().is_symlink()||meta.len()>max{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=vec![];File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(max+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>max{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(b)
}
fn field<'a>(line:&'a str,k:&str)->Option<&'a str>{
 let q=format!("{k}=");line.trim().split('|').find_map(|v|v.strip_prefix(&q))
}
struct Issuer{generation:usize,head:String,key:String}
fn current(native315:&Path,registry:&Path,anchor:&Path,pubkey:&Path)->Result<Issuer,String>{
 let before=read(anchor,2048)?;
 let key=hash(&read(pubkey,8192)?)?;
 let verify=Command::new(native315).arg("authorize").arg(registry).arg(pubkey).arg(anchor)
   .output().map_err(|_|"NATIVE315_UNAVAILABLE_HOLD")?;
 if !verify.status.success(){return Err("RETIRED_OR_STALE_ISSUER_HOLD".into());}
 let authorization=String::from_utf8(verify.stdout).map_err(|_|"NATIVE315_UTF8_HOLD")?;
 if authorization.lines().count()!=1||!authorization.starts_with("SAPPHON315|1|key_status=CURRENT_SOURCE_OWNED_ONLY|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|s|authorization.contains(s)){return Err("NATIVE315_AUTHORIZATION_SCHEMA_HOLD".into());}
 let audit=Command::new(native315).arg("audit").arg(registry).output().map_err(|_|"NATIVE315_AUDIT_UNAVAILABLE_HOLD")?;
 if !audit.status.success(){return Err("NATIVE315_AUDIT_REJECTED_HOLD".into());}
 let txt=String::from_utf8(audit.stdout).map_err(|_|"NATIVE315_AUDIT_UTF8_HOLD")?;
 if txt.lines().count()!=1||!txt.starts_with("SAPPHON315|1|audit=VALID_SOURCE_OWNED|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|s|txt.contains(s)){return Err("NATIVE315_AUDIT_SCHEMA_HOLD".into());}
 let gen=field(&txt,"rows").ok_or("ISSUER_GENERATION_MISSING_HOLD")?;
 let n=gen.parse::<usize>().map_err(|_|"ISSUER_GENERATION_INVALID_HOLD")?;
 let head=field(&txt,"head").ok_or("ISSUER_HEAD_MISSING_HOLD")?;
 if n==0||n>1024||gen!=n.to_string()||!h64(head)||
 field(&authorization,"head")!=Some(head)||field(&txt,"current_key")!=Some(key.as_str())||
 read(anchor,2048)?!=before{return Err("ISSUER_LINEAGE_OR_ANCHOR_CHANGED_HOLD".into());}
 Ok(Issuer{generation:n,head:head.into(),key})
}
fn envelope(native315:&Path,registry:&Path,anchor:&Path,pubkey:&Path,freeze:&Path,expected:&str,nonce:&str)->Result<String,String>{
 if !h64(expected)||!h64(nonce){return Err("EXPECTED_OR_NONCE_FORMAT_HOLD".into());}
 let issuer=current(native315,registry,anchor,pubkey)?;
 let freeze_hash=hash(&read(freeze,2048)?)?;
 let anchor_hash=hash(&read(anchor,2048)?)?;
 let body=format!("SAPPHON326GENERATION|1|issuer_generation={}|issuer_rotation_head={}|issuer_key_sha256={}|issuer_anchor_sha256={anchor_hash}|minority_freeze_sha256={freeze_hash}|expected_minority_head={expected}|challenge={nonce}|issuer_independence=UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",issuer.generation,issuer.head,issuer.key);
 Ok(format!("{body}GENERATION_SHA256|{}\n",hash(body.as_bytes())?))
}
fn verify_signed(pubkey:&Path,message:&Path,signature:&Path)->Result<(),String>{
 if read(signature,64)?.len()!=64{return Err("ISSUER_SIGNATURE_LENGTH_HOLD".into());}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"]).arg(pubkey).arg("-in").arg(message).arg("-sigfile").arg(signature).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("ISSUER_GENERATION_SIGNATURE_INVALID_HOLD".into());}Ok(())
}
fn accept(a:&[String])->Result<String,String>{
 // accept native315 issuer_registry issuer_anchor issuer_pub expected_issuer_head
 // native325 native324 minority_registry expected_minor_head freeze pinned_freeze nonce
 // generation_envelope signature_envelope challenge325 signature325
 // native323 original_cpC original_refC native322 native320 native319
 // cpA refA dirA tipA cpB refB dirB tipB cpC refC dirC tipC
 if !h64(&a[6])||!h64(&a[10])||!h64(&a[12])||!h64(&a[13]){return Err("EXPECTED_PIN_OR_NONCE_HOLD".into());}
 let now=current(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]))?;
 if now.head!=a[6]{return Err("ISSUER_GENERATION_HEAD_STALE_HOLD".into());}
 let bytes=envelope(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[11]),&a[10],&a[13])?;
 if read(Path::new(&a[14]),2048)?!=bytes.as_bytes(){return Err("ISSUER_GENERATION_ENVELOPE_MISMATCH_HOLD".into());}
 verify_signed(Path::new(&a[5]),Path::new(&a[14]),Path::new(&a[15]))?;
 // Native 325 checks real signature on its own canonical minority challenge.
 let o=Command::new(&a[7]).arg("accept").arg(&a[8]).arg(&a[9]).arg(&a[10])
  .arg(&a[5]).arg(&now.key).arg(&a[11]).arg(&a[12]).arg(&a[13])
  .arg(&a[16]).arg(&a[17]).args(&a[18..34])
  .output().map_err(|_|"NATIVE325_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE325_SIGNED_CHALLENGE_OR_REPLAY_REJECTED_HOLD".into());}
 let txt=String::from_utf8(o.stdout).map_err(|_|"NATIVE325_UTF8_HOLD")?;
 if txt.lines().count()!=1||!txt.starts_with("SAPPHON325|1|record=ISSUER_SIGNED_CHALLENGE_CONSUMED_SOURCE_OWNED|")||
 !["|issuer_independence=UNVERIFIED|","|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|txt.contains(v))||
 field(&txt,"challenge")!=Some(a[13].as_str()){return Err("NATIVE325_RESULT_UNTRUSTED_HOLD".into());}
 Ok(format!("SAPPHON326|1|record=GENERATION_PINNED_ISSUER_CHALLENGE_CONSUMED|issuer_generation={}|issuer_head={}|issuer_public_key_sha256={}|minority_challenge={}|lineage_authentication=SOURCE_OWNED_ONLY|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",now.generation,now.head,now.key,a[13]))
}
fn run(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("prepare"),10) if a[9]=="stdout"=>
   Ok(envelope(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),&a[7],&a[8])?.trim_end().into()),
  (Some("accept"),34)=>accept(a),
  _=>Err("USAGE prepare <native315> <issuer_registry> <issuer_anchor> <issuer_pub> <freeze323> <expected324head> <nonce64> stdout | accept <native315> <issuer_registry> <issuer_anchor> <issuer_pub> <expected_issuer_head> <native325> <native324> <minority_registry> <expected_minority_head> <freeze323> <pinned_freeze_sha256> <nonce64> <envelope326> <signature326> <challenge325> <signature325> <native323> <original_cpC> <original_refC> <native322> <native320> <native319> <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB> <cpC> <refC> <dirC> <tipC>".into())
 }
}
fn main(){let args:Vec<_>=env::args().collect();match run(&args){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn hash_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn hash_shape(){assert!(h64(&"e".repeat(64)));assert!(!h64("e"));}
}
