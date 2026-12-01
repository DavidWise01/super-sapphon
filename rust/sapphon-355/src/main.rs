//! SAPPHON-355: signed custody-checkpoint delivery, conditional on a caller-pinned key.
//! Offline simulation only: no independent custodian connection, quorum, or recovery.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(bytes).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let digest=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(digest){return Err("SHA_FORMAT_HOLD".into())}Ok(digest.to_owned())
}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"EVIDENCE_UNAVAILABLE_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("EVIDENCE_FILE_TYPE_HOLD".into())}
 let mut bytes=Vec::new();
 File::open(path).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut bytes).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if bytes.len() as u64>cap{return Err("EVIDENCE_CAP_HOLD".into())}
 Ok(bytes)
}
fn field<'a>(line:&'a str,k:&str)->Option<&'a str>{
 line.split('|').find_map(|v|v.strip_prefix(&format!("{k}=")))
}
struct Delivery{custodian:String,challenge:String,sessions:u64,anchor:String,enrollment:String}
fn decode(bytes:&[u8])->Result<Delivery,String>{
 let t=std::str::from_utf8(bytes).map_err(|_|"DELIVERY_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("DELIVERY_LINES_HOLD".into())}
 let line=t.trim_end_matches('\n');
 let custodian=field(line,"custodian").ok_or("CUSTODIAN_MISSING_HOLD")?.to_owned();
 let challenge=field(line,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.to_owned();
 let n=field(line,"sessions").ok_or("SESSIONS_MISSING_HOLD")?;
 let sessions=n.parse::<u64>().map_err(|_|"SESSIONS_FORMAT_HOLD")?;
 let anchor=field(line,"anchor_sha256").ok_or("ANCHOR_MISSING_HOLD")?.to_owned();
 let enrollment=field(line,"enrollment_sha256").ok_or("ENROLLMENT_MISSING_HOLD")?.to_owned();
 if ![&custodian,&challenge,&anchor,&enrollment].iter().all(|s|hex(s))||n!=sessions.to_string(){
  return Err("DELIVERY_FIELDS_HOLD".into())}
 let expected=format!("SAPPHON355DELIVERY|1|custodian={custodian}|challenge={challenge}|sessions={sessions}|anchor_sha256={anchor}|enrollment_sha256={enrollment}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if t!=expected{return Err("DELIVERY_SCHEMA_HOLD".into())}
 Ok(Delivery{custodian,challenge,sessions,anchor,enrollment})
}
fn signed(doc:&Path,sig:&Path,key:&Path,pin:&str)->Result<Delivery,String>{
 if !hex(pin){return Err("KEY_PIN_INVALID_HOLD".into())}
 let original_key=read(key,4096)?;
 if sha(&original_key)?!=pin{return Err("CUSTODIAN_KEY_SUBSTITUTED_HOLD".into())}
 let original_signature=read(sig,128)?;
 if original_signature.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into())}
 let original_doc=read(doc,2048)?;
 let delivery=decode(&original_doc)?;
 if delivery.custodian!=pin{return Err("CUSTODIAN_IDENTITY_HOLD".into())}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key)
  .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig)
  .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("ED25519_INVALID_HOLD".into())}
 if original_key!=read(key,4096)?||original_signature!=read(sig,128)?||
    original_doc!=read(doc,2048)?{return Err("EVIDENCE_CHANGED_HOLD".into())}
 Ok(delivery)
}
fn anchor_count(anchor:&[u8])->Result<u64,String>{
 let t=std::str::from_utf8(anchor).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("ANCHOR_LINES_HOLD".into())}
 let first=t.lines().next().ok_or("ANCHOR_EMPTY_HOLD")?;
 let n=field(first,"sessions").ok_or("ANCHOR_SESSIONS_HOLD")?;
 let count=n.parse::<u64>().map_err(|_|"ANCHOR_SESSIONS_INVALID_HOLD")?;
 if n!=count.to_string(){return Err("ANCHOR_SESSIONS_NONCANONICAL_HOLD".into())}
 Ok(count)
}
fn verify(a:&[String])->Result<String,String>{
 // verify <log353> <anchor354> <delivery355> <sig> <custodianpub> <custodianpin>
 //        <challenge> <min_sessions> <enrollment_pin> <rust354_binary>
 let d=signed(Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),&a[7])?;
 if !hex(&a[8])||d.challenge!=a[8]{return Err("CHALLENGE_UNEXPECTED_HOLD".into())}
 let min=a[9].parse::<u64>().map_err(|_|"MINIMUM_SESSIONS_INVALID_HOLD")?;
 if min.to_string()!=a[9]||d.sessions<min{return Err("STALE_CUSTODIAN_HISTORY_HOLD".into())}
 if !hex(&a[10])||d.enrollment!=a[10]{return Err("ENROLLMENT_PIN_MISMATCH_HOLD".into())}
 let ab=read(Path::new(&a[3]),2048)?;
 if sha(&ab)?!=d.anchor||anchor_count(&ab)?!=d.sessions{
  return Err("SIGNED_ANCHOR_MISMATCH_HOLD".into())}
 let out=Command::new(&a[11]).arg("verify").args([&a[2],&a[3],&d.anchor,&d.enrollment])
  .output().map_err(|_|"NATIVE354_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE354_REJECTED_HOLD".into())}
 let proof=String::from_utf8(out.stdout).map_err(|_|"NATIVE354_UTF8_HOLD")?;
 if proof.lines().count()!=1||
  !proof.starts_with("SAPPHON354|1|assessment=FIXED_PIN_WITNESS_CONTINUITY_HOLD|")||
  !proof.contains(&format!("|pinned_sessions={}|",d.sessions))||
  !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|v|proof.contains(v)){
   return Err("NATIVE354_BOUNDARY_HOLD".into())}
 if ab!=read(Path::new(&a[3]),2048)?{return Err("ANCHOR_CHANGED_HOLD".into())}
 Ok(format!("SAPPHON355|1|comparison=SIGNED_CUSTODIAN_ANCHOR_HOLD|delivered_sessions={}|minimum_sessions={min}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",d.sessions))
}
fn compare(a:&[String])->Result<String,String>{
 // compare <deliveryA> <signatureA> <deliveryB> <signatureB> <pubkey> <pin>
 let x=signed(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[6]),&a[7])?;
 let y=signed(Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),&a[7])?;
 if x.challenge!=y.challenge||x.enrollment!=y.enrollment{
  return Err("DIFFERENT_SIGNED_CONTEXT_HOLD".into())}
 if x.sessions!=y.sessions{return Err("HIGHWATER_DISAGREEMENT_NEEDS_ANCESTRY_HOLD".into())}
 if x.anchor!=y.anchor{return Err("SIGNED_CUSTODIAN_EQUIVOCATION_HOLD".into())}
 Ok("SAPPHON355|1|comparison=NO_CONFLICT_OBSERVED_HOLD|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw".into())
}
fn run(a:&[String])->Result<String,String>{
 match(a.get(1).map(String::as_str),a.len()){
  (Some("verify"),12)=>verify(a),
  (Some("compare"),8)=>compare(a),
  _=>Err("USAGE verify <log353> <anchor354> <delivery355> <sig> <pub> <pubpin64> <expected_challenge64> <min_sessions> <enrollment_pin64> <rust354> | compare <deliveryA> <sigA> <deliveryB> <sigB> <pub> <pubpin64>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn sample()->String{format!("SAPPHON355DELIVERY|1|custodian={}|challenge={}|sessions=2|anchor_sha256={}|enrollment_sha256={}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64))}
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn canonical_rejection(){assert_eq!(decode(sample().as_bytes()).unwrap().sessions,2);assert!(decode(sample().replace("sessions=2","sessions=02").as_bytes()).is_err());assert!(decode(sample().replace("admission=DENY","admission=ALLOW").as_bytes()).is_err())}
}