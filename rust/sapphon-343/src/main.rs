//! SAPPHON-343: Ed25519 caller-pinned custody-claim verification.
//! A verified signature is NOT proof of independently administered custody.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let h=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?.to_string();
 if !hex(&h){return Err("SHA_FORMAT_HOLD".into())}Ok(h)
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut b=vec![];File::open(p).map_err(|_|"OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"READ_HOLD")?;
 if b.len() as u64>cap{return Err("READ_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{s.split('|').find_map(|x|x.strip_prefix(&format!("{k}=")))}
#[derive(Debug,Clone)]
struct Claim{issuer:String,challenge:String,epoch:u64,highwater:u64,head:String,freeze:String}
fn claim(data:&[u8])->Result<Claim,String>{
 let t=std::str::from_utf8(data).map_err(|_|"CLAIM_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.ends_with('\n'){return Err("CLAIM_LINES_HOLD".into())}
 let line=t.trim_end_matches('\n');
 let issuer=field(line,"issuer").ok_or("ISSUER_MISSING_HOLD")?.to_string();
 let challenge=field(line,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.to_string();
 let epoch_text=field(line,"epoch").ok_or("EPOCH_MISSING_HOLD")?;
 let n_text=field(line,"highwater").ok_or("HIGHWATER_MISSING_HOLD")?;
 let epoch=epoch_text.parse::<u64>().map_err(|_|"EPOCH_FORMAT_HOLD")?;
 let highwater=n_text.parse::<u64>().map_err(|_|"HIGHWATER_FORMAT_HOLD")?;
 let head=field(line,"head").ok_or("HEAD_MISSING_HOLD")?.to_string();
 let freeze=field(line,"freeze_sha256").ok_or("FREEZE_MISSING_HOLD")?.to_string();
 if !hex(&issuer)||!hex(&challenge)||!hex(&head)||!hex(&freeze)||
 epoch.to_string()!=epoch_text||highwater.to_string()!=n_text{return Err("CLAIM_CANONICAL_HOLD".into())}
 let canonical=format!("SAPPHON343|1|issuer={issuer}|challenge={challenge}|epoch={epoch}|highwater={highwater}|head={head}|freeze_sha256={freeze}|custody=CALLER_ASSERTED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if t!=canonical{return Err("CLAIM_SCHEMA_HOLD".into())}
 Ok(Claim{issuer,challenge,epoch,highwater,head,freeze})
}
fn verify_sig(claim_path:&Path,sig:&Path,key:&Path,expected_key_hash:&str)->Result<Claim,String>{
 if !hex(expected_key_hash){return Err("PUBKEY_PIN_FORMAT_HOLD".into())}
 let kb=read(key,4096)?;
 if sha(&kb)?!=expected_key_hash{return Err("PUBLIC_KEY_REPLACED_HOLD".into())}
 let sig_bytes=read(sig,128)?;
 if sig_bytes.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into())}
 let signed=read(claim_path,2048)?;let parsed=claim(&signed)?;
 if parsed.issuer!=expected_key_hash{return Err("ISSUER_KEY_MISMATCH_HOLD".into())}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key)
  .arg("-rawin").arg("-in").arg(claim_path).arg("-sigfile").arg(sig)
  .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("ED25519_SIGNATURE_INVALID_HOLD".into())}
 if signed!=read(claim_path,2048)?||kb!=read(key,4096)?||sig_bytes!=read(sig,128)?{return Err("SIGNATURE_INPUT_CHANGED_HOLD".into())}
 Ok(parsed)
}
fn signed_receipt_matches(c:&Claim,receipt:&Path)->Result<(),String>{
 let b=read(receipt,2048)?;let t=std::str::from_utf8(&b).map_err(|_|"RECEIPT_UTF8_HOLD")?;
 if t.lines().count()!=2||!t.ends_with('\n'){return Err("RECEIPT_LINES_HOLD".into())}
 let body=format!("SAPPHON342RECEIPT|1|highwater={}|head={}|freeze_sha256={}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n",c.highwater,c.head,c.freeze);
 let expected=format!("{body}RECEIPT_SHA256|{}\n",sha(body.as_bytes())?);
 if t!=expected{return Err("CLAIM_RECEIPT_DIVERGED_HOLD".into())}
 Ok(())
}
fn verify(a:&[String])->Result<String,String>{
 // verify <registry> <receipt342> <claim343> <signature> <pubkey> <pubkeypin64> <rust342> <expectedchallenge64>
 let c=verify_sig(Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),&a[7])?;
 if !hex(&a[9])||c.challenge!=a[9]{return Err("CHALLENGE_BINDING_HOLD".into())}
 signed_receipt_matches(&c,Path::new(&a[3]))?;
 let receipt_bytes=read(Path::new(&a[3]),2048)?;let receipt_hash=sha(&receipt_bytes)?;
 let o=Command::new(&a[8]).arg("verify").arg(&a[2]).arg(&a[3]).arg(&receipt_hash)
 .output().map_err(|_|"NATIVE342_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE342_PREFIX_REJECTED_HOLD".into())}
 let t=String::from_utf8(o.stdout).map_err(|_|"NATIVE342_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.starts_with("SAPPHON342|1|comparison=PINNED_PREFIX_MATCHES|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|x|t.contains(x)){
 return Err("NATIVE342_BOUNDARY_HOLD".into())}
 if receipt_bytes!=read(Path::new(&a[3]),2048)?{return Err("RECEIPT_RACE_HOLD".into())}
 Ok(format!("SAPPHON343|1|assessment=SIGNED_PINNED_PREFIX_MATCHES_HOLD|epoch={}|highwater={}|signature=ED25519_VALID|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",c.epoch,c.highwater))
}
fn compare(a:&[String])->Result<String,String>{
 // compare <claimA> <sigA> <claimB> <sigB> <pubkey> <pubkeypin>
 let first=verify_sig(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[6]),&a[7])?;
 let second=verify_sig(Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),&a[7])?;
 if first.issuer!=second.issuer||first.epoch!=second.epoch||first.challenge!=second.challenge||first.freeze!=second.freeze{
  return Err("CLAIMS_DIFFERENT_CONTEXT_HOLD".into())}
 if first.highwater!=second.highwater||first.head!=second.head{return Err("AUTHENTICATED_EQUIVOCATION_DETECTED_HOLD".into())}
 Ok(format!("SAPPHON343|1|comparison=NO_PAIRWISE_EQUIVOCATION_OBSERVED|epoch={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",first.epoch))
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("verify"),10)=>verify(a),
 (Some("compare"),8)=>compare(a),
 _=>Err("USAGE verify <registry341> <receipt342> <signed_claim343> <signature> <pubkey_pem> <expected_pubkey_sha256> <rust342> <expected_challenge64> | compare <claimA> <sigA> <claimB> <sigB> <pubkey_pem> <expected_pubkey_sha256>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn raw(issuer:&str,challenge:&str,epoch:u64,highwater:u64)->String{
 format!("SAPPHON343|1|issuer={issuer}|challenge={challenge}|epoch={epoch}|highwater={highwater}|head={}|freeze_sha256={}|custody=CALLER_ASSERTED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","c".repeat(64),"d".repeat(64))
 }
 #[test]fn canonical(){let r=raw(&"a".repeat(64),&"b".repeat(64),7,12);let c=claim(r.as_bytes()).unwrap();assert_eq!(c.epoch,7);assert_eq!(c.highwater,12);assert!(claim(r.replace("epoch=7","epoch=07").as_bytes()).is_err())}
 #[test]fn bad_fields(){let r=raw(&"a".repeat(64),&"b".repeat(64),1,0);assert!(claim(r.replace("decision=HOLD","decision=PASS").as_bytes()).is_err());assert!(claim(r[..r.len()-1].as_bytes()).is_err())}
 #[test]fn vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
}
