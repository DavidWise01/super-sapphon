//! SAPPHON-362: root-signed custodian enrollment and historical receipt lookup.
//! This file-backed verifier does NOT prove external custody or revocation completeness.
//! All observations retain independent_witnesses=0 and decision=HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(x:&str)->bool{x.len()==64&&x.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut child=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 child.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(bytes).map_err(|_|"SHA_WRITE_HOLD")?;
 let out=child.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !out.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let text=String::from_utf8(out.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let value=text.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(value){return Err("SHA_FORMAT_HOLD".into())}Ok(value.into())
}
fn read(path:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"EVIDENCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("EVIDENCE_TYPE_OR_SIZE_HOLD".into())}
 let mut b=Vec::new();File::open(path).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut b).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if b.len() as u64>limit{return Err("EVIDENCE_CAP_HOLD".into())}Ok(b)
}
fn f<'a>(line:&'a str,k:&str)->Option<&'a str>{line.split('|').find_map(|x|x.strip_prefix(&format!("{k}=")))}
fn count(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"SESSION_NUMBER_HOLD")?;if n.to_string()!=s{return Err("NONCANONICAL_SESSION_HOLD".into())}Ok(n)}
fn verify_signature(doc:&Path,sig:&Path,key:&Path,expected:&str)->Result<Vec<u8>,String>{
 if !hex(expected){return Err("KEY_PIN_FORMAT_HOLD".into())}
 let keybytes=read(key,4096)?;if sha(&keybytes)?!=expected{return Err("KEY_SUBSTITUTED_HOLD".into())}
 let sigbytes=read(sig,128)?;if sigbytes.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into())}
 let document=read(doc,2048)?;
 let out=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key)
 .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig)
 .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("ROOT_SIGNATURE_INVALID_HOLD".into())}
 if keybytes!=read(key,4096)?||sigbytes!=read(sig,128)?||document!=read(doc,2048)?{
 return Err("SIGNATURE_RACE_HOLD".into())}Ok(document)
}
fn enrollment(raw:&[u8],root:&str,a:&str,b:&str,wa:&str,wb:&str,anchor:&str,challenge:&str,n:u64)->Result<(),String>{
 let t=std::str::from_utf8(raw).map_err(|_|"ENROLL_UTF8_HOLD")?;
 let expected=format!("SAPPHON362ENROLL|1|root={root}|custodian_a={a}|custodian_b={b}|witness_a={wa}|witness_b={wb}|challenge={challenge}|minimum_sessions={n}|anchor360_sha256={anchor}|scope=ROOT_WITNESS_CHECKPOINTS|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if t!=expected{return Err("ENROLLMENT_CONTEXT_MISMATCH_HOLD".into())}Ok(())
}
fn revoked(raw:&[u8],root:&str,custodian:&str,enrollment_pin:&str,challenge:&str)->Result<(),String>{
 let t=std::str::from_utf8(raw).map_err(|_|"REVOCATION_UTF8_HOLD")?;
 let line=t.strip_suffix('\n').ok_or("REVOCATION_TERMINATOR_HOLD")?;
 let epoch=count(f(line,"epoch").ok_or("REVOCATION_EPOCH_HOLD")?)?;
 if epoch==0{return Err("REVOCATION_ZERO_EPOCH_HOLD".into())}
 let expected=format!("SAPPHON362REVOKE|1|root={root}|custodian={custodian}|enrollment_sha256={enrollment_pin}|challenge={challenge}|epoch={epoch}|reason=KEY_RETIRED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if t!=expected{return Err("REVOCATION_CONTEXT_HOLD".into())}Ok(())
}
fn verify(a:&[String])->Result<String,String>{
 // verify <history360> <anchor360> <outsidepin> <witnessA> <witnessB> <rust360>
 // <challenge> <min_sessions> <receiptA> <sigA> <pubA> <pinA>
 // <receiptB> <sigB> <pubB> <pinB> <rust361>
 // <enrollment362> <enrollsig> <rootpub> <rootpin> <enrollpin>
 // <revocation_or_NONE> <revocation_sig_or_NONE>
 if a.len()!=26{return Err("VERIFY_ARGUMENTS_HOLD".into())}
 let (a_pin,b_pin,root_pin,anchor_pin)=(&a[13],&a[17],&a[22],&a[4]);
 if ![a_pin,b_pin,root_pin,anchor_pin,&a[5],&a[6],&a[8],&a[23]].iter().all(|s|hex(s))||
 a_pin==b_pin||root_pin==a_pin||root_pin==b_pin||a[5]==a[6]{
 return Err("DUPLICATE_ROLE_OR_BAD_PINS_HOLD".into())}
 let minimum=count(&a[9])?;
 let en=verify_signature(Path::new(&a[19]),Path::new(&a[20]),Path::new(&a[21]),root_pin)?;
 if sha(&en)?!=a[23]{return Err("FIXED_ENROLLMENT_PIN_MISMATCH_HOLD".into())}
 enrollment(&en,root_pin,a_pin,b_pin,&a[5],&a[6],anchor_pin,&a[8],minimum)?;
 if a[24]!="NONE"||a[25]!="NONE"{
  if a[24]=="NONE"||a[25]=="NONE"{return Err("INCOMPLETE_REVOCATION_EVIDENCE_HOLD".into())}
  let rev=verify_signature(Path::new(&a[24]),Path::new(&a[25]),Path::new(&a[21]),root_pin)?;
  let t=std::str::from_utf8(&rev).map_err(|_|"REVOCATION_UTF8_HOLD")?;
  let victim=f(t.trim_end_matches('\n'),"custodian").ok_or("REVOCATION_ID_HOLD")?;
  if victim!=a_pin&&victim!=b_pin{return Err("UNRELATED_REVOCATION_HOLD".into())}
  revoked(&rev,root_pin,victim,&a[23],&a[8])?;
  return Err("ROOT_SIGNED_CUSTODIAN_REVOCATION_HOLD".into())
 }
 let history=read(Path::new(&a[2]),8*1024*1024)?;
 let anchor=read(Path::new(&a[3]),2048)?;
 if sha(&anchor)?!=*anchor_pin{return Err("HISTORICAL_PIN_CHANGED_HOLD".into())}
 let out=Command::new(&a[18]).arg("verify").args(&a[2..18])
 .output().map_err(|_|"NATIVE361_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE361_REJECTED_HOLD".into())}
 let proof=String::from_utf8(out.stdout).map_err(|_|"NATIVE361_UTF8_HOLD")?;
 if proof.lines().count()!=1||
 !proof.starts_with("SAPPHON361|1|assessment=TWO_SIGNED_CUSTODY_RECEIPTS_MATCH_HOLD|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|x|proof.contains(x)){
 return Err("NATIVE361_BOUNDARY_HOLD".into())}
 if en!=read(Path::new(&a[19]),2048)?||history!=read(Path::new(&a[2]),8*1024*1024)?||
 anchor!=read(Path::new(&a[3]),2048)?{return Err("HISTORICAL_EVIDENCE_CHANGED_HOLD".into())}
 Ok(format!("SAPPHON362|1|assessment=PINNED_ENROLLMENT_AND_READ_ONLY_RECEIPTS_HOLD|minimum_sessions={minimum}|root_signer=VERIFIED|revocation_status=NOT_OBSERVED_NOT_PROVEN_CLEAR|retrieval=LOCAL_FILE_ONLY|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn run(a:&[String])->Result<String,String>{
 match a.get(1).map(String::as_str){Some("verify")=>verify(a),
 _=>Err("USAGE verify <history360> <anchor360> <outsidepin> <witnessA> <witnessB> <rust360> <challenge> <min_sessions> <receiptA> <sigA> <pubA> <pinA> <receiptB> <sigB> <pubB> <pinB> <rust361> <enrollment362> <enrollsig> <rootpub> <rootpin> <enrollpin> <revocation_or_NONE> <revocation_sig_or_NONE>".into())}
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn digest_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn number_format(){assert_eq!(count("13").unwrap(),13);assert!(count("013").is_err());assert!(count("-1").is_err())}
 #[test]fn exact_enrollment(){let a="a".repeat(64);let b="b".repeat(64);let c="c".repeat(64);let d="d".repeat(64);let e="e".repeat(64);let f="f".repeat(64);
 let s=format!("SAPPHON362ENROLL|1|root={a}|custodian_a={b}|custodian_b={c}|witness_a={d}|witness_b={e}|challenge={f}|minimum_sessions=1|anchor360_sha256={a}|scope=ROOT_WITNESS_CHECKPOINTS|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 assert!(enrollment(s.as_bytes(),&a,&b,&c,&d,&e,&a,&f,1).is_ok());
 assert!(enrollment(s.replace("decision=HOLD","decision=PASS").as_bytes(),&a,&b,&c,&d,&e,&a,&f,1).is_err());}
}