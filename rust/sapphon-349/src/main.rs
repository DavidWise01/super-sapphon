//! SAPPHON-349: dual-signed custodian rotation with historical continuity.
//! No proof of organizational independence; all decisions remain HOLD.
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
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut b=vec![];File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(t:&'a str,k:&str)->Option<&'a str>{t.split('|').find_map(|x|x.strip_prefix(&format!("{k}=")))}
fn verify_signature(path:&Path,signature:&Path,pubkey:&Path,expected_pin:&str)->Result<Vec<u8>,String>{
 if !hex(expected_pin){return Err("KEY_PIN_FORMAT_HOLD".into())}
 let key=read(pubkey,4096)?;
 if sha(&key)?!=expected_pin{return Err("KEY_SUBSTITUTED_HOLD".into())}
 let sig=read(signature,128)?;if sig.len()!=64{return Err("SIG_LENGTH_HOLD".into())}
 let before=read(path,2048)?;
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(pubkey).arg("-rawin").arg("-in").arg(path).arg("-sigfile").arg(signature).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("ED25519_SIGNATURE_HOLD".into())}
 if before!=read(path,2048)?||key!=read(pubkey,4096)?||sig!=read(signature,128)?{return Err("SIGNED_INPUT_RACE_HOLD".into())}
 Ok(before)
}
struct Delivery {pin:String,challenge:String,seq:u64,anchor:String,freeze:String}
fn delivery(path:&Path)->Result<Delivery,String>{
 let b=read(path,2048)?;
 let t=std::str::from_utf8(&b).map_err(|_|"DELIVERY_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.ends_with('\n'){return Err("DELIVERY_LINES_HOLD".into())}
 let line=t.trim_end_matches('\n');
 let pin=field(line,"custodian").ok_or("CUSTODIAN_MISSING_HOLD")?.to_owned();
 let challenge=field(line,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.to_owned();
 let s=field(line,"sequence").ok_or("SEQ_MISSING_HOLD")?;
 let seq=s.parse::<u64>().map_err(|_|"SEQ_FORMAT_HOLD")?;
 let anchor=field(line,"anchor_sha256").ok_or("ANCHOR_MISSING_HOLD")?.to_owned();
 let freeze=field(line,"freeze_sha256").ok_or("FREEZE_MISSING_HOLD")?.to_owned();
 if ![&pin,&challenge,&anchor,&freeze].iter().all(|x|hex(x))||s!=seq.to_string(){return Err("DELIVERY_FIELDS_HOLD".into())}
 let canonical=format!("SAPPHON348DELIVERY|1|custodian={pin}|challenge={challenge}|sequence={seq}|anchor_sha256={anchor}|freeze_sha256={freeze}|custody=EXTERNAL_CONTROL_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if t!=canonical{return Err("DELIVERY_SCHEMA_HOLD".into())}
 Ok(Delivery{pin,challenge,seq,anchor,freeze})
}
fn require_348(binary:&str,journal:&str,anchor:&str,del:&str,sig:&str,key:&str,pin:&str,challenge:&str,rust347:&str)->Result<(),String>{
 let o=Command::new(binary).arg("verify").args([journal,anchor,del,sig,key,pin,challenge,"0",rust347]).output().map_err(|_|"NATIVE348_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE348_REJECTED_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"NATIVE348_UTF8_HOLD")?;
 if s.lines().count()!=1||!s.starts_with("SAPPHON348|1|delivery=SIGNED_PINNED_PREFIX_MATCH_HOLD|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|k|s.contains(k)){return Err("NATIVE348_BOUNDARY_HOLD".into())}
 Ok(())
}
fn verify(a:&[String])->Result<String,String>{
 if a.len()!=21{return Err("VERIFY_ARG_COUNT_HOLD".into())}
 let old=delivery(Path::new(&a[5]))?;
 let new=delivery(Path::new(&a[11]))?;
 if old.pin!=a[8]||new.pin!=a[14]||old.challenge!=a[9]||new.challenge!=a[15]{return Err("DELIVERY_ROLE_CONTEXT_HOLD".into())}
 if old.pin==new.pin||old.challenge==new.challenge{return Err("REUSED_ROLE_OR_CHALLENGE_HOLD".into())}
 if old.freeze!=new.freeze||new.seq<=old.seq{return Err("ROTATION_NO_ADVANCE_HOLD".into())}
 let rotation=Path::new(&a[16]);
 let bytes=read(rotation,2048)?;
 if sha(&bytes)?!=a[19]{return Err("ROTATION_OUTSIDE_PIN_CHANGED_HOLD".into())}
 if bytes!=verify_signature(rotation,Path::new(&a[17]),Path::new(&a[7]),&a[8])? ||
 bytes!=verify_signature(rotation,Path::new(&a[18]),Path::new(&a[13]),&a[14])?{
  return Err("ROTATION_SIGNATURE_RACE_HOLD".into())}
 let expected=format!("SAPPHON349ROTATE|1|old_custodian={}|new_custodian={}|old_challenge={}|new_challenge={}|old_sequence={}|new_sequence={}|old_anchor_sha256={}|new_anchor_sha256={}|freeze_sha256={}|old_status=REVOKED_FOR_SUCCESSOR|new_status=CHALLENGE_BOUND|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",old.pin,new.pin,old.challenge,new.challenge,old.seq,new.seq,old.anchor,new.anchor,old.freeze);
 if bytes!=expected.as_bytes(){return Err("ROTATION_CANONICAL_OR_REVOKED_HOLD".into())}
 require_348(&a[2],&a[3],&a[4],&a[5],&a[6],&a[7],&a[8],&a[9],&a[20])?;
 require_348(&a[2],&a[3],&a[10],&a[11],&a[12],&a[13],&a[14],&a[15],&a[20])?;
 if bytes!=read(rotation,2048)?{return Err("ROTATION_CHANGED_HOLD".into())}
 Ok(format!("SAPPHON349|1|rotation=DUAL_SIGNED_CONTINUITY_HOLD|old_sequence={}|new_sequence={}|old_status=REVOKED_FOR_SUCCESSOR|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",old.seq,new.seq))
}
fn run(a:&[String])->Result<String,String>{match a.get(1).map(String::as_str){
 Some("verify")=>verify(a),
 _=>Err("USAGE verify <rust348> <journal346> <old_anchor347> <old_delivery348> <old_sig> <old_pubkey> <old_pin64> <old_challenge64> <new_anchor347> <new_delivery348> <new_sig> <new_pubkey> <new_pin64> <new_challenge64> <rotation349> <old_rotation_sig> <new_rotation_sig> <expected_rotation_sha256> <rust347>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn pins(){assert!(hex(&"a".repeat(64)));assert!(!hex(&"A".repeat(64)))}
}