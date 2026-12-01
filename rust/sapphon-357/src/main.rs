//! SAPPHON-357: dual-signed trust-root succession against an immutable caller pin.
//! Cryptographic consistency is qualified; independent root custody remains HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(x:&str)->bool{x.len()==64&&x.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(bytes).map_err(|_|"SHA_STDIN_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let digest=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(digest){return Err("SHA_FORMAT_HOLD".into())}
 Ok(digest.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"EVIDENCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("EVIDENCE_TYPE_SIZE_HOLD".into())}
 let mut b=Vec::new();File::open(p).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("EVIDENCE_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(line:&'a str,k:&str)->Option<&'a str>{line.split('|').find_map(|p|p.strip_prefix(&format!("{k}=")))}
fn signed(doc:&Path,sig:&Path,pubkey:&Path,pin:&str)->Result<Vec<u8>,String>{
 if !hex(pin){return Err("KEY_PIN_FORMAT_HOLD".into())}
 let key=read(pubkey,4096)?;if sha(&key)?!=pin{return Err("KEY_PIN_SUBSTITUTION_HOLD".into())}
 let signature=read(sig,128)?;if signature.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into())}
 let content=read(doc,2048)?;
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(pubkey)
  .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("ED25519_SIGNATURE_HOLD".into())}
 if key!=read(pubkey,4096)?||signature!=read(sig,128)?||content!=read(doc,2048)?{return Err("SIGNED_SOURCE_CHANGED_HOLD".into())}
 Ok(content)
}
fn count(x:&str)->Result<u64,String>{
 let n=x.parse::<u64>().map_err(|_|"EPOCH_INVALID_HOLD")?;
 if n.to_string()!=x{return Err("EPOCH_NONCANONICAL_HOLD".into())}Ok(n)
}
struct Rotation{old:String,new:String,challenge:String,epoch:u64,prior:String,delegation:String,retrieval:String}
fn rotation(content:&[u8])->Result<Rotation,String>{
 let text=std::str::from_utf8(content).map_err(|_|"ROTATION_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=1{return Err("ROTATION_LINES_HOLD".into())}
 let line=text.trim_end_matches('\n');
 let old=field(line,"old_root").ok_or("OLD_ROOT_HOLD")?.to_string();
 let new=field(line,"new_root").ok_or("NEW_ROOT_HOLD")?.to_string();
 let challenge=field(line,"challenge").ok_or("CHALLENGE_HOLD")?.to_string();
 let epoch=count(field(line,"epoch").ok_or("EPOCH_HOLD")?)?;
 let prior=field(line,"predecessor_rotation_sha256").ok_or("PREDECESSOR_HOLD")?.to_string();
 let delegation=field(line,"delegation356_sha256").ok_or("DELEGATION_HOLD")?.to_string();
 let retrieval=field(line,"retrieval356_sha256").ok_or("RETRIEVAL_HOLD")?.to_string();
 if ![&old,&new,&challenge,&prior,&delegation,&retrieval].iter().all(|v|hex(v))||old==new{return Err("ROOT_OR_CONTEXT_INVALID_HOLD".into())}
 let expected=format!("SAPPHON357ROTATE|1|old_root={old}|new_root={new}|challenge={challenge}|epoch={epoch}|predecessor_rotation_sha256={prior}|delegation356_sha256={delegation}|retrieval356_sha256={retrieval}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if text!=expected{return Err("ROTATION_CANONICAL_HOLD".into())}
 Ok(Rotation{old,new,challenge,epoch,prior,delegation,retrieval})
}
fn verify(a:&[String])->Result<String,String>{
 // verify <rotation> <old_sig> <new_sig> <old_pub> <old_pin> <new_pub> <new_pin>
 //        <expected_rotation_sha256> <expected_challenge> <expected_epoch>
 //        <expected_predecessor_rotation_sha256> <delegation356> <retrieval356>
 if a.len()!=15{return Err("VERIFY_ARGS_HOLD".into())}
 let doc=Path::new(&a[2]);let content=read(doc,2048)?;
 if !hex(&a[9])||sha(&content)?!=a[9]{return Err("OUTSIDE_ROTATION_PIN_CHANGED_HOLD".into())}
 let old=signed(doc,Path::new(&a[3]),Path::new(&a[5]),&a[6])?;
 let new=signed(doc,Path::new(&a[4]),Path::new(&a[7]),&a[8])?;
 if old!=content||new!=content{return Err("DUAL_SIGNATURE_CHANGED_HOLD".into())}
 let r=rotation(&content)?;
 if r.old!=a[6]||r.new!=a[8]||!hex(&a[10])||r.challenge!=a[10]||
  !hex(&a[12])||r.prior!=a[12]||r.epoch!=count(&a[11])?{return Err("HISTORICAL_ROOT_OR_CHALLENGE_HOLD".into())}
 if r.epoch==0{return Err("ZERO_EPOCH_HOLD".into())}
 let delegation=read(Path::new(&a[13]),2048)?;
 let retrieval=read(Path::new(&a[14]),2048)?;
 if sha(&delegation)?!=r.delegation||sha(&retrieval)?!=r.retrieval{
  return Err("ORIGINAL_356_EVIDENCE_REPLACED_HOLD".into())}
 let dt=std::str::from_utf8(&delegation).map_err(|_|"DELEGATION_UTF8_HOLD")?;
 let rt=std::str::from_utf8(&retrieval).map_err(|_|"RETRIEVAL_UTF8_HOLD")?;
 if !dt.starts_with(&format!("SAPPHON356DELEGATE|1|root={}|",r.old))||
  !rt.starts_with("SAPPHON356RETRIEVE|1|")||
  !dt.contains(&format!("|challenge={}|",r.challenge))||
  !rt.contains(&format!("|challenge={}|",r.challenge))||
  !dt.ends_with("|decision=HOLD|watermark=.dlw\n")||
  !rt.ends_with("|decision=HOLD|watermark=.dlw\n"){
   return Err("ORIGINAL_356_CONTEXT_HOLD".into())}
 if content!=read(doc,2048)?||delegation!=read(Path::new(&a[13]),2048)?||
  retrieval!=read(Path::new(&a[14]),2048)?{return Err("POSTCHECK_RACE_HOLD".into())}
 Ok(format!("SAPPHON357|1|comparison=DUAL_SIGNED_ROOT_SUCCESSION_HOLD|epoch={}|old_root=PIN_MATCH|new_root=PIN_MATCH|outside_pin=CALLER_SUPPLIED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",r.epoch))
}
fn run(a:&[String])->Result<String,String>{
 match a.get(1).map(String::as_str){
  Some("verify")=>verify(a),
  _=>Err("USAGE verify <rotation357> <old_sig> <new_sig> <old_pub> <old_pin64> <new_pub> <new_pin64> <expected_rotation_sha256> <expected_challenge64> <epoch> <expected_predecessor_sha256> <delegation356> <retrieval356>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn canonical_epochs(){assert_eq!(count("18").unwrap(),18);assert!(count("018").is_err());assert!(count("-1").is_err())}
 #[test]fn root_diversity(){let old="a".repeat(64);let c="b".repeat(64);
  let t=format!("SAPPHON357ROTATE|1|old_root={old}|new_root={old}|challenge={c}|epoch=1|predecessor_rotation_sha256={c}|delegation356_sha256={c}|retrieval356_sha256={c}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
  assert!(rotation(t.as_bytes()).is_err());}
}