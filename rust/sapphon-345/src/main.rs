//! SAPPHON-345: challenge attestation with three separately pinned key roles.
//! Distinct Ed25519 keys do not establish independent physical custody.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let h=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?.to_string();
 if !h64(&h){return Err("SHA_FORMAT_HOLD".into())}Ok(h)
}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut b=vec![];File::open(path).map_err(|_|"OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"READ_HOLD")?;
 if b.len() as u64>cap{return Err("READ_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{s.split('|').find_map(|x|x.strip_prefix(&format!("{k}=")))}
fn signed(path:&Path,sig:&Path,key:&Path,pin:&str)->Result<Vec<u8>,String>{
 if !h64(pin){return Err("PIN_FORMAT_HOLD".into())}
 let kb=read(key,4096)?;
 if sha(&kb)?!=pin{return Err("KEY_CHANGED_HOLD".into())}
 let sb=read(sig,128)?;
 if sb.len()!=64{return Err("SIGNATURE_SIZE_HOLD".into())}
 let data=read(path,2048)?;
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key)
  .arg("-rawin").arg("-in").arg(path).arg("-sigfile").arg(sig).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("SIGNATURE_INVALID_HOLD".into())}
 if data!=read(path,2048)?||kb!=read(key,4096)?||sb!=read(sig,128)?{
  return Err("SIGNED_INPUT_RACE_HOLD".into())}
 Ok(data)
}
fn run(a:&[String])->Result<String,String>{
 // verify <rust344> <enroll> <enrollsig> <authoritypub> <authoritypin>
 // <claim> <claimsig> <witnesspub> <witnesspin> <freeze64> <challenge64>
 // <attestation> <attestsig> <attestorpub> <attestorpin> <expected_external_attestation_sha256>
 if a.len()!=18||a.get(1).map(String::as_str)!=Some("verify"){
  return Err("USAGE verify <rust344> <enroll> <enrollsig> <authoritypub> <authoritypin> <claim> <claimsig> <witnesspub> <witnesspin> <freeze64> <challenge64> <attestation> <signature> <attestorpub> <attestorpin> <external_attestation_sha256>".into())}
 let authority=&a[6];let witness=&a[10];let attestor=&a[16];let freeze=&a[11];let challenge=&a[12];
 if ![authority,witness,attestor,freeze,challenge,&a[17]].iter().all(|x|h64(x)){
  return Err("EXPECTED_CONTEXT_INVALID_HOLD".into())}
 if authority==witness||authority==attestor||witness==attestor{return Err("THREE_KEY_ROLES_COLLAPSED_HOLD".into())}
 let data=signed(Path::new(&a[13]),Path::new(&a[14]),Path::new(&a[15]),attestor)?;
 if sha(&data)?!=a[17]{return Err("EXTERNAL_ATTESTATION_PIN_MISMATCH_HOLD".into())}
 let t=std::str::from_utf8(&data).map_err(|_|"ATTEST_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.ends_with('\n'){return Err("ATTEST_LINES_HOLD".into())}
 let line=t.trim_end_matches('\n');
 let epoch=field(line,"epoch").ok_or("ATTEST_EPOCH_MISSING_HOLD")?;
 let n=epoch.parse::<u64>().map_err(|_|"ATTEST_EPOCH_FORMAT_HOLD")?;
 if epoch!=n.to_string(){return Err("ATTEST_EPOCH_CANONICAL_HOLD".into())}
 let expected=format!("SAPPHON345ATTEST|1|attestor_sha256={attestor}|authority_sha256={authority}|witness_sha256={witness}|freeze_sha256={freeze}|challenge={challenge}|epoch={n}|attestation=CHALLENGE_OBSERVED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if t!=expected{return Err("ATTEST_CONTEXT_REWRITTEN_HOLD".into())}
 let o=Command::new(&a[2]).arg("verify").args(&a[3..13]).output().map_err(|_|"NATIVE344_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE344_ENROLLMENT_REJECTED_HOLD".into())}
 let proof=String::from_utf8(o.stdout).map_err(|_|"NATIVE344_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON344|1|enrollment=AUTHORITY_SIGNATURE_VALID|witness_claim=ED25519_VALID|")||
 !proof.contains(&format!("|epoch={n}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|v|proof.contains(v)){
  return Err("NATIVE344_SECURITY_BOUNDARY_HOLD".into())}
 if data!=read(Path::new(&a[13]),2048)?{return Err("ATTEST_RACE_HOLD".into())}
 Ok(format!("SAPPHON345|1|assessment=CHALLENGE_ATTESTED_SOURCE_OWNED_HOLD|epoch={n}|distinct_public_keys=3|attestor_signature=ED25519_VALID|expected_outside_pin=CALLER_SUPPLIED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(t)=>println!("{t}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn lower_hex(){assert!(h64(&"a".repeat(64)));assert!(!h64(&"A".repeat(64)));assert!(!h64("a"))}
}