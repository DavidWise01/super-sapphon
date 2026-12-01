//! SAPPHON-344: pinned enrollment authorization, two-key role separation, custody HOLD.
//! Verification of signatures is not evidence of independence of key controllers.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let h=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?.to_string();
 if !hex(&h){return Err("SHA_FORMAT_HOLD".into())}Ok(h)
}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut b=vec![];File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(s:&'a str,key:&str)->Option<&'a str>{s.split('|').find_map(|x|x.strip_prefix(&format!("{key}=")))}
fn signed(path:&Path,sig:&Path,key:&Path,pin:&str)->Result<Vec<u8>,String>{
 if !hex(pin){return Err("KEY_PIN_FORMAT_HOLD".into())}
 let key_before=read(key,4096)?;
 if sha(&key_before)?!=pin{return Err("KEY_PIN_CHANGED_HOLD".into())}
 let signature=read(sig,128)?;
 if signature.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into())}
 let before=read(path,2048)?;
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key)
 .arg("-rawin").arg("-in").arg(path).arg("-sigfile").arg(sig)
 .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("ED25519_SIGNATURE_REJECTED_HOLD".into())}
 if before!=read(path,2048)?||key_before!=read(key,4096)?||signature!=read(sig,128)?{
  return Err("SIGNED_INPUT_CHANGED_HOLD".into())}
 Ok(before)
}
struct Enrollment{witness:String,freeze:String,epoch:u64,challenge:String}
fn enrollment(bytes:&[u8],issuer:&str)->Result<Enrollment,String>{
 let t=std::str::from_utf8(bytes).map_err(|_|"ENROLL_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("ENROLL_LINES_HOLD".into())}
 let l=t.trim_end_matches('\n');
 let witness=field(l,"witness_sha256").ok_or("WITNESS_MISSING_HOLD")?;
 let freeze=field(l,"freeze_sha256").ok_or("FREEZE_MISSING_HOLD")?;
 let challenge=field(l,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?;
 let ep=field(l,"epoch").ok_or("EPOCH_MISSING_HOLD")?;
 let epoch=ep.parse::<u64>().map_err(|_|"EPOCH_PARSE_HOLD")?;
 if !hex(issuer)||!hex(witness)||!hex(freeze)||!hex(challenge)||ep!=epoch.to_string()||issuer==witness{return Err("ENROLL_FIELDS_HOLD".into())}
 let expected=format!("SAPPHON344ENROLL|1|authority_sha256={issuer}|witness_sha256={witness}|freeze_sha256={freeze}|challenge={challenge}|epoch={epoch}|role=WITNESS_ONLY|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if t!=expected{return Err("ENROLL_SCHEMA_HOLD".into())}
 Ok(Enrollment{witness:witness.into(),freeze:freeze.into(),epoch,challenge:challenge.into()})
}
fn claim(bytes:&[u8],witness:&str,e:&Enrollment)->Result<(),String>{
 let t=std::str::from_utf8(bytes).map_err(|_|"CLAIM_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("CLAIM_LINES_HOLD".into())}
 let l=t.trim_end_matches('\n');
 let high=field(l,"highwater").ok_or("HIGHWATER_MISSING_HOLD")?;
 let head=field(l,"head").ok_or("HEAD_MISSING_HOLD")?;
 let n=high.parse::<u64>().map_err(|_|"HIGHWATER_FORMAT_HOLD")?;
 if n.to_string()!=high||!hex(head){return Err("CLAIM_FIELDS_HOLD".into())}
 let expected=format!("SAPPHON343|1|issuer={witness}|challenge={}|epoch={}|highwater={n}|head={head}|freeze_sha256={}|custody=CALLER_ASSERTED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",e.challenge,e.epoch,e.freeze);
 if t!=expected{return Err("CLAIM_ENROLLMENT_MISMATCH_HOLD".into())}
 Ok(())
}
fn verify(a:&[String])->Result<String,String>{
 // verify <enroll> <enrollsig> <authoritypub> <authoritypin> <claim343> <claimsig> <witnesspub> <witnesspin> <expectedfreeze> <expectedchallenge>
 let authority=&a[5];let witness=&a[9];
 if !hex(&a[10])||!hex(&a[11]){return Err("EXPECTED_CONTEXT_FORMAT_HOLD".into())}
 if authority==witness{return Err("KEY_ROLES_COLLAPSED_HOLD".into())}
 let en= signed(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),authority)?;
 let e=enrollment(&en,authority)?;
 if e.witness!=*witness||e.freeze!=a[10]||e.challenge!=a[11]{return Err("ENROLLMENT_EXPECTED_CONTEXT_HOLD".into())}
 let c=signed(Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),witness)?;
 claim(&c,witness,&e)?;
 Ok(format!("SAPPHON344|1|enrollment=AUTHORITY_SIGNATURE_VALID|witness_claim=ED25519_VALID|role_separation=TWO_DISTINCT_PUBLIC_KEYS|epoch={}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",e.epoch))
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("verify"),12)=>verify(a),
 _=>Err("USAGE verify <enroll344> <enrollsig> <authoritypub> <authoritysha256> <claim343> <claimsig> <witnesspub> <witnesssha256> <expectedfreeze64> <expectedchallenge64>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(t)=>println!("{t}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn reject_collapsed_roles(){let a="a".repeat(64);let t=format!("SAPPHON344ENROLL|1|authority_sha256={a}|witness_sha256={a}|freeze_sha256={}|challenge={}|epoch=1|role=WITNESS_ONLY|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","b".repeat(64),"c".repeat(64));assert!(enrollment(t.as_bytes(),&a).is_err())}
 #[test]fn reject_modified_constitution(){let a="a".repeat(64);let b="b".repeat(64);let t=format!("SAPPHON344ENROLL|1|authority_sha256={a}|witness_sha256={b}|freeze_sha256={}|challenge={}|epoch=1|role=WITNESS_ONLY|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","c".repeat(64),"d".repeat(64));assert!(enrollment(t.as_bytes(),&a).is_ok());assert!(enrollment(t.replace("admission=DENY","admission=ALLOW").as_bytes(),&a).is_err())}
}