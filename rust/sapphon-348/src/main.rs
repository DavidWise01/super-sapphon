//! SAPPHON-348: signed custodian-delivery comparison (offline fixtures), all decisions HOLD.
//! The caller must independently source both public-key pin and minimum highwater.
//! Filesystem delivery is a simulation; no independent service is connected.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let h=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?.to_string();
 if !hex(&h){return Err("SHA_FORMAT_HOLD".into())}Ok(h)
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"SOURCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("SOURCE_TYPE_HOLD".into())}
 let mut b=vec![];File::open(p).map_err(|_|"SOURCE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"SOURCE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("SOURCE_CAP_HOLD".into())}Ok(b)
}
fn fld<'a>(s:&'a str,k:&str)->Option<&'a str>{s.split('|').find_map(|f|f.strip_prefix(&format!("{k}=")))}
#[derive(Clone)]
struct Delivery{issuer:String,challenge:String,sequence:u64,anchor_hash:String,freeze:String}
fn decode(raw:&[u8])->Result<Delivery,String>{
 let s=std::str::from_utf8(raw).map_err(|_|"DELIVERY_UTF8_HOLD")?;
 if !s.ends_with('\n')||s.lines().count()!=1{return Err("DELIVERY_LINES_HOLD".into())}
 let t=s.trim_end_matches('\n');
 let issuer=fld(t,"custodian").ok_or("CUSTODIAN_MISSING_HOLD")?.to_owned();
 let challenge=fld(t,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.to_owned();
 let seq=fld(t,"sequence").ok_or("SEQUENCE_MISSING_HOLD")?;
 let sequence=seq.parse::<u64>().map_err(|_|"SEQUENCE_INVALID_HOLD")?;
 let anchor_hash=fld(t,"anchor_sha256").ok_or("ANCHOR_HASH_MISSING_HOLD")?.to_owned();
 let freeze=fld(t,"freeze_sha256").ok_or("FREEZE_MISSING_HOLD")?.to_owned();
 if !hex(&issuer)||!hex(&challenge)||!hex(&anchor_hash)||!hex(&freeze)||seq!=sequence.to_string(){return Err("DELIVERY_FIELDS_HOLD".into())}
 let canonical=format!("SAPPHON348DELIVERY|1|custodian={issuer}|challenge={challenge}|sequence={sequence}|anchor_sha256={anchor_hash}|freeze_sha256={freeze}|custody=EXTERNAL_CONTROL_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if s!=canonical{return Err("DELIVERY_SCHEMA_HOLD".into())}
 Ok(Delivery{issuer,challenge,sequence,anchor_hash,freeze})
}
fn signed(delivery:&Path,signature:&Path,key:&Path,pin:&str)->Result<Delivery,String>{
 if !hex(pin){return Err("KEY_PIN_INVALID_HOLD".into())}
 let kb=read(key,4096)?;if hash(&kb)?!=pin{return Err("CUSTODIAN_KEY_SUBSTITUTED_HOLD".into())}
 let sb=read(signature,128)?;if sb.len()!=64{return Err("SIGNATURE_SIZE_HOLD".into())}
 let db=read(delivery,2048)?;let d=decode(&db)?;
 if d.issuer!=pin{return Err("CUSTODIAN_IDENTITY_HOLD".into())}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key)
  .arg("-rawin").arg("-in").arg(delivery).arg("-sigfile").arg(signature).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("DELIVERY_SIGNATURE_REJECTED_HOLD".into())}
 if db!=read(delivery,2048)?||kb!=read(key,4096)?||sb!=read(signature,128)?{return Err("SIGNED_INPUT_CHANGED_HOLD".into())}
 Ok(d)
}
fn anchor_fields(raw:&[u8])->Result<(u64,String),String>{
 let s=std::str::from_utf8(raw).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if s.lines().count()!=2||!s.ends_with('\n'){return Err("ANCHOR_LINES_HOLD".into())}
 let line=s.lines().next().ok_or("ANCHOR_EMPTY_HOLD")?;
 let v=fld(line,"sequence").ok_or("ANCHOR_SEQUENCE_HOLD")?;
 let n=v.parse::<u64>().map_err(|_|"ANCHOR_SEQUENCE_INVALID_HOLD")?;
 let freeze=fld(line,"freeze_sha256").ok_or("ANCHOR_FREEZE_HOLD")?.to_string();
 if v!=n.to_string()||!hex(&freeze){return Err("ANCHOR_FIELDS_HOLD".into())}
 Ok((n,freeze))
}
fn verify(a:&[String])->Result<String,String>{
 // verify <journal> <anchor> <delivery> <signature> <pubkey> <expected_pubkey_sha256> <expected_challenge> <minimum_highwater> <rust347>
 let d=signed(Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),&a[7])?;
 if !hex(&a[8])||d.challenge!=a[8]{return Err("CHALLENGE_REPLAY_OR_MISMATCH_HOLD".into())}
 let minimum=a[9].parse::<u64>().map_err(|_|"MINIMUM_HIGHWATER_HOLD")?;
 if a[9]!=minimum.to_string()||d.sequence<minimum{return Err("STALE_EXTERNAL_DELIVERY_HOLD".into())}
 let anchor=read(Path::new(&a[3]),2048)?;
 if hash(&anchor)?!=d.anchor_hash{return Err("DELIVERED_ANCHOR_MISMATCH_HOLD".into())}
 let (sequence,freeze)=anchor_fields(&anchor)?;
 if sequence!=d.sequence||freeze!=d.freeze{return Err("DELIVERY_ANCHOR_CONTEXT_HOLD".into())}
 let o=Command::new(&a[10]).arg("verify").arg(&a[2]).arg(&a[3]).arg(&d.anchor_hash).output().map_err(|_|"NATIVE347_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE347_REJECTED_HOLD".into())}
 let proof=String::from_utf8(o.stdout).map_err(|_|"NATIVE347_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON347|1|comparison=FIXED_EXTERNAL_PIN_PREFIX_MATCH_HOLD|")||
 !proof.contains(&format!("|pinned_highwater={sequence}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|p|proof.contains(p)){return Err("NATIVE347_BOUNDARY_HOLD".into())}
 if anchor!=read(Path::new(&a[3]),2048)?{return Err("ANCHOR_CHANGED_HOLD".into())}
 Ok(format!("SAPPHON348|1|delivery=SIGNED_PINNED_PREFIX_MATCH_HOLD|minimum_highwater={minimum}|delivered_highwater={sequence}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn compare(a:&[String])->Result<String,String>{
 // compare <deliveryA> <sigA> <deliveryB> <sigB> <pubkey> <pin>
 let x=signed(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[6]),&a[7])?;
 let y=signed(Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),&a[7])?;
 if x.issuer!=y.issuer||x.challenge!=y.challenge||x.freeze!=y.freeze{return Err("DELIVERIES_DIFFERENT_CONTEXT_HOLD".into())}
 if x.sequence==y.sequence&&x.anchor_hash!=y.anchor_hash{return Err("SIGNED_CONFLICTING_HISTORIES_HOLD".into())}
 if x.sequence!=y.sequence{return Err("DIFFERENT_HIGHWATER_NEEDS_PREFIX_PROOF_HOLD".into())}
 Ok("SAPPHON348|1|comparison=NO_SAME_SEQUENCE_CONFLICT_OBSERVED|custody=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw".into())
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("verify"),11)=>verify(a),
 (Some("compare"),8)=>compare(a),
 _=>Err("USAGE verify <journal346> <anchor347> <delivery348> <signature> <public_key> <pinned_pubkey_sha256> <expected_challenge64> <minimum_highwater> <rust347> | compare <deliveryA> <signatureA> <deliveryB> <signatureB> <public_key> <pinned_pubkey_sha256>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn good()->String{format!("SAPPHON348DELIVERY|1|custodian={}|challenge={}|sequence=7|anchor_sha256={}|freeze_sha256={}|custody=EXTERNAL_CONTROL_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64))}
 #[test]fn canonical(){assert_eq!(decode(good().as_bytes()).unwrap().sequence,7);assert!(decode(good().replace("sequence=7","sequence=07").as_bytes()).is_err())}
 #[test]fn hold_is_fixed(){assert!(decode(good().replace("admission=DENY","admission=ALLOW").as_bytes()).is_err());assert!(decode(good()[..good().len()-1].as_bytes()).is_err())}
 #[test]fn sha_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
}