//! SAPPHON-288 detached Ed25519 challenge verification, strict HOLD.
//! Never changes source state, authorizes recovery, or auto-enrolls keys.
//! Explicit pins are caller supplied, NOT independently authenticated identities.
use std::{collections::BTreeSet,env,fs::{self,File},io::Read,path::Path,process::{Command,exit}};
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn safe(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn sha(b:&[u8])->Result<String,String>{
 use std::{io::Write,process::Stdio};
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_SPAWN")?;
 p.stdin.take().ok_or("HASH_STDIN")?.write_all(b).map_err(|_|"HASH_WRITE")?;
 let o=p.wait_with_output().map_err(|_|"HASH_WAIT")?;
 if !o.status.success(){return Err("HASH_FAILURE".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"HASH_OUTPUT")?;
 let x=s.split_whitespace().next().ok_or("HASH_EMPTY")?;
 if !hex64(x){return Err("HASH_FORMAT".into());}Ok(x.into())
}
fn bytes(p:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("FILE_TYPE_OR_SIZE".into());}
 let mut v=Vec::new();
 File::open(p).map_err(|_|"FILE_OPEN")?.take(limit+1).read_to_end(&mut v).map_err(|_|"FILE_READ")?;
 if v.len() as u64>limit{return Err("FILE_SIZE_RACE".into());}Ok(v)
}
fn manifest(p:&Path)->Result<String,String>{
 let b=bytes(p,16384)?;
 let s=std::str::from_utf8(&b).map_err(|_|"BUNDLE_UTF8")?;
 if !s.ends_with('\n'){return Err("BUNDLE_TRUNCATED".into());}
 let rows:Vec<_>=s.lines().collect();
 if rows.len()!=8||!rows[0].starts_with("SAPPHON287|1|")||!rows[7].starts_with("BUNDLE_SHA256|"){return Err("BUNDLE_SCHEMA".into());}
 for (i,name) in ["transaction.intent","transaction.attempt","transaction.ack","key-ledger.log"].iter().enumerate(){
  if !rows[i+1].starts_with(&format!("FILE|{name}|")){return Err("BUNDLE_FILE_ORDER".into());}
 }
 if !rows[5].starts_with("AUDIT_SHA256|")||!rows[6].starts_with("SAPPHON285|1|"){return Err("BUNDLE_AUDIT_SCHEMA".into());}
 let h=rows[7].trim_start_matches("BUNDLE_SHA256|");
 if !hex64(h)||sha((rows[..7].join("\n")+"\n").as_bytes())?!=h{return Err("BUNDLE_HASH_MISMATCH".into());}
 if sha(format!("{}\n",rows[6]).as_bytes())?!=rows[5].trim_start_matches("AUDIT_SHA256|"){return Err("BUNDLE_AUDIT_HASH_MISMATCH".into());}
 Ok(h.into())
}
fn challenge(witness:&str,nonce:&str,bundle:&str)->Result<String,String>{
 if !safe(witness)||!hex64(nonce)||!hex64(bundle){return Err("CHALLENGE_ARGUMENT_INVALID".into());}
 Ok(format!("SAPPHON288|1|witness={witness}|nonce={nonce}|bundle_sha256={bundle}|purpose=DETACHED_CUSTODY_CHALLENGE|decision=HOLD|watermark=.dlw\n"))
}
fn verify(challenge_path:&Path,signature_path:&Path,public_key:&Path,bundle:&Path,witness:&str,nonce:&str)->Result<String,String>{
 let bundle_digest=manifest(bundle)?;
 let expected=challenge(witness,nonce,&bundle_digest)?;
 let actual=bytes(challenge_path,1024)?;
 if actual!=expected.as_bytes(){return Err("CHALLENGE_SUBSTITUTION_OR_REPLAY_HOLD".into());}
 let signature=bytes(signature_path,64)?;
 if signature.len()!=64{return Err("ED25519_SIGNATURE_SIZE_INVALID".into());}
 let key=bytes(public_key,8192)?;
 if key.is_empty(){return Err("EMPTY_PUBLIC_KEY".into());}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"])
  .arg(public_key).arg("-in").arg(challenge_path).arg("-sigfile").arg(signature_path)
  .output().map_err(|_|"OPENSSL_UNAVAILABLE")?;
 if !o.status.success(){return Err("DETACHED_SIGNATURE_INVALID_HOLD".into());}
 Ok(format!("SAPPHON288|1|signature=VALID_ED25519|witness={witness}|nonce={nonce}|bundle_sha256={bundle_digest}|key_enrollment=UNVERIFIED|independent_custody=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("challenge"),5)=>{let bundle=manifest(Path::new(&a[2]))?;Ok(challenge(&a[3],&a[4],&bundle)?.trim_end_matches('\n').into())}
  (Some("verify"),8)=>verify(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),&a[6],&a[7]),
  // Read-only review of previously separately verified signed challenge records.
  // Every repeated (witness,nonce) pair is rejected even if bundle hashes agree.
  (Some("review"),n) if n>=4&&n<=19=>{
   let mut pairs=BTreeSet::new();let mut bundles=BTreeSet::new();
   for p in &a[2..]{
    let s=String::from_utf8(bytes(Path::new(p),4096)?).map_err(|_|"REVIEW_UTF8")?;
    if !s.ends_with('\n')||s.lines().count()!=1||!s.starts_with("SAPPHON288|1|signature=VALID_ED25519|")||!s.contains("|key_enrollment=UNVERIFIED|independent_custody=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|"){return Err("REVIEW_RECORD_INVALID".into());}
    let mut who=None;let mut nonce=None;let mut hash=None;
    for part in s.trim_end_matches('\n').split('|'){
     if let Some(x)=part.strip_prefix("witness="){if who.replace(x).is_some(){return Err("REVIEW_DUPLICATE_FIELD".into());}}
     if let Some(x)=part.strip_prefix("nonce="){if nonce.replace(x).is_some(){return Err("REVIEW_DUPLICATE_FIELD".into());}}
     if let Some(x)=part.strip_prefix("bundle_sha256="){if hash.replace(x).is_some(){return Err("REVIEW_DUPLICATE_FIELD".into());}}
    }
    let (w,n,h)=(who.ok_or("REVIEW_WITNESS_MISSING")?,nonce.ok_or("REVIEW_NONCE_MISSING")?,hash.ok_or("REVIEW_BUNDLE_MISSING")?);
    if !safe(w)||!hex64(n)||!hex64(h){return Err("REVIEW_SCHEMA".into());}
    if !pairs.insert((w.to_string(),n.to_string())){return Err("REPLAYED_WITNESS_NONCE_HOLD".into());}
    bundles.insert(h.to_string());
   }
   Ok(format!("SAPPHON288|1|review={}|claims={}|bundle_count={}|independent_custody=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",if bundles.len()==1{"SOURCE_OWNED_AGREEMENT"}else{"CONTRADICTORY_BUNDLES_RETAINED"},a.len()-2,bundles.len()))
  },
  _=>Err("USAGE challenge <bundle> <witness> <nonce_hex64> | verify <challenge> <signature> <public_key> <bundle> <witness> <nonce_hex64> | review <verified_claim1> <verified_claim2> [...claims]".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn nonce_must_be_exact(){assert!(challenge("w","bad",&"a".repeat(64)).is_err());}
 #[test]fn challenge_determinism(){let a=challenge("w",&"a".repeat(64),&"b".repeat(64)).unwrap();assert_eq!(a,challenge("w",&"a".repeat(64),&"b".repeat(64)).unwrap());}
 #[test]fn wrong_witness_rejected(){assert!(challenge("../bad",&"a".repeat(64),&"b".repeat(64)).is_err());}
 #[test]fn hash_known(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
}
