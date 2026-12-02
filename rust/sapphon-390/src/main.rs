//! SAPPHON-390 — complete historical challenge-response recovery, HOLD.
//! Re-verify every Ed25519 response against immutable-format SAPPHON-389
//! SHA-256 commitments and the original caller-pinned ancestry.
use std::{env,fs::{self,File},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn digest(data:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(data).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let v=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(v){return Err("SHA_FORMAT_HOLD".into())}Ok(v.to_owned())
}
fn read(path:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"ORIGINAL_RESPONSE_UNAVAILABLE_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err("ORIGINAL_RESPONSE_INVALID_TYPE_HOLD".into())}
 let mut v=Vec::new();File::open(path).map_err(|_|"ORIGINAL_RESPONSE_OPEN_HOLD")?.take(max+1).read_to_end(&mut v).map_err(|_|"ORIGINAL_RESPONSE_READ_HOLD")?;
 if v.len() as u64>max{return Err("ORIGINAL_RESPONSE_CAP_HOLD".into())}Ok(v)
}
fn field<'a>(l:&'a str,key:&str)->Option<&'a str>{l.split('|').find_map(|x|x.strip_prefix(&format!("{key}=")))}
fn number(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"NUMBER_INVALID_HOLD")?;if n.to_string()!=s{return Err("NUMBER_NONCANONICAL_HOLD".into())}Ok(n)}
fn evidence(dir:&Path,i:usize,role:&str,extension:&str)->PathBuf{dir.join(format!("{i:06}.{role}.{extension}"))}
struct Claim{custodian:String,nonce:String,prior384:String,next384:String,prior386:String,next386:String,root:String,enrollment:String,prior:u64,successor:u64}
fn claim(raw:&[u8])->Result<Claim,String>{
 let t=std::str::from_utf8(raw).map_err(|_|"RESPONSE_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("RESPONSE_LINES_HOLD".into())}
 let l=t.trim_end_matches('\n');
 let c=Claim{
  custodian:field(l,"custodian").ok_or("SIGNER_MISSING_HOLD")?.into(),
  nonce:field(l,"challenge").ok_or("NONCE_MISSING_HOLD")?.into(),
  prior384:field(l,"prior_pin384").ok_or("PRIOR_LEDGER_HOLD")?.into(),
  next384:field(l,"successor_pin384").ok_or("SUCCESSOR_LEDGER_HOLD")?.into(),
  prior386:field(l,"prior_pin386").ok_or("PRIOR_ARCHIVE_HOLD")?.into(),
  next386:field(l,"successor_pin386").ok_or("SUCCESSOR_ARCHIVE_HOLD")?.into(),
  root:field(l,"root").ok_or("ROOT_MISSING_HOLD")?.into(),
  enrollment:field(l,"enrollment367").ok_or("ENROLLMENT_MISSING_HOLD")?.into(),
  prior:number(field(l,"prior_challenges").ok_or("PRIOR_COUNT_HOLD")?)?,
  successor:number(field(l,"successor_challenges").ok_or("SUCCESSOR_COUNT_HOLD")?)?
 };
 if ![&c.custodian,&c.nonce,&c.prior384,&c.next384,&c.prior386,&c.next386,&c.root,&c.enrollment].iter().all(|v|hex(v))||
 c.prior==0||c.successor<=c.prior{return Err("CLAIM_FIELDS_HOLD".into())}
 let exact=format!("SAPPHON388CUSTODY|1|custodian={}|challenge={}|prior_pin384={}|successor_pin384={}|prior_pin386={}|successor_pin386={}|root={}|enrollment367={}|prior_challenges={}|successor_challenges={}|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",
  c.custodian,c.nonce,c.prior384,c.next384,c.prior386,c.next386,c.root,c.enrollment,c.prior,c.successor);
 if t!=exact{return Err("RESPONSE_NONCANONICAL_HOLD".into())}Ok(c)
}
fn signed(dir:&Path,i:usize,role:&str,identity:&str,expected_hash:&str)->Result<Claim,String>{
 let receipt=evidence(dir,i,role,"claim");
 let signature=evidence(dir,i,role,"sig");
 let pubkey=evidence(dir,i,role,"pub");
 let doc=read(&receipt,2048)?;let sig=read(&signature,128)?;let key=read(&pubkey,4096)?;
 if digest(&doc)?!=expected_hash{return Err("ORIGINAL_RESPONSE_HASH_CHANGED_HOLD".into())}
 if digest(&key)?!=identity||sig.len()!=64{return Err("ORIGINAL_SIGNER_OR_SIGNATURE_CHANGED_HOLD".into())}
 let parsed=claim(&doc)?;
 if parsed.custodian!=identity{return Err("CUSTODIAN_IDENTITY_CHANGED_HOLD".into())}
 let check=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(&pubkey)
  .arg("-rawin").arg("-in").arg(&receipt).arg("-sigfile").arg(&signature)
  .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !check.status.success(){return Err("ORIGINAL_ED25519_REJECTED_HOLD".into())}
 if doc!=read(&receipt,2048)?||sig!=read(&signature,128)?||key!=read(&pubkey,4096)?{
  return Err("ORIGINAL_SIGNED_EVIDENCE_RACE_HOLD".into())}Ok(parsed)
}
fn verify(a:&[String])->Result<String,String>{
 // verify <ledger379> <checkpoint379> <outside_pin> <root> <enroll367>
 // <custA> <custB> <rust379> <response_archive> <minimum_challenges>
 if a.len()!=12{return Err("VERIFY_ARGUMENTS_HOLD".into())}
 if ![&a[4],&a[5],&a[6],&a[7],&a[8]].iter().all(|s|hex(s))||a[7]==a[8]{
  return Err("FROZEN_ENROLLMENT_FORMAT_HOLD".into())}
 let minimum=number(&a[11])?;
 let dir=Path::new(&a[10]);let md=fs::symlink_metadata(dir).map_err(|_|"ARCHIVE_MISSING_HOLD")?;
 if !md.is_dir()||md.file_type().is_symlink(){return Err("ARCHIVE_TYPE_HOLD".into())}
 let original=read(Path::new(&a[2]),CAP)?;
 let t=std::str::from_utf8(&original).map_err(|_|"LEDGER_UTF8_HOLD")?;
 if !t.ends_with('\n'){return Err("LEDGER_TRUNCATED_HOLD".into())}
 let genesis=t.lines().next().ok_or("GENESIS_MISSING_HOLD")?;
 let expected=format!("SAPPHON389LEDGER|1|root={}|enrollment367={}|custodian_a={}|custodian_b={}|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",&a[5],&a[6],&a[7],&a[8]);
 if genesis!=expected{return Err("ENROLLMENT_SUBSTITUTED_HOLD".into())}
 let lines:Vec<_>=t.lines().skip(1).collect();
 if (lines.len() as u64) < minimum || lines.len() > 8192{return Err("CHALLENGE_HIGHWATER_OR_CAPACITY_HOLD".into())}
 let checkpoint=read(Path::new(&a[3]),2048)?;
 if digest(&checkpoint)?!=a[4]{return Err("ORIGINAL_OUTSIDE_PIN_CHANGED_HOLD".into())}
 let audit=Command::new(&a[9]).arg("audit").args([&a[2],&a[5],&a[6],&a[7],&a[8]]).output().map_err(|_|"NATIVE389_AUDIT_MISSING_HOLD")?;
 if !audit.status.success(){return Err("NATIVE389_CHAIN_REJECTED_HOLD".into())}
 let comparison=Command::new(&a[9]).arg("compare").args([&a[2],&a[3],&a[4],&a[7],&a[8]])
 .output().map_err(|_|"NATIVE389_COMPARE_MISSING_HOLD")?;
 if !comparison.status.success(){return Err("NATIVE389_HISTORICAL_PIN_REJECTED_HOLD".into())}
 let proof=String::from_utf8(comparison.stdout).map_err(|_|"PROOF_UTF8_HOLD")?;
 if proof.lines().count()!=1||
 !proof.starts_with("SAPPHON389|1|assessment=FIXED_NONCE_LEDGER_PREFIX_HOLD|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|x|proof.contains(x)){
  return Err("NATIVE389_CONSTITUTION_HOLD".into())}
 for(i,l) in lines.iter().enumerate(){
  if number(field(l,"sequence").ok_or("SEQUENCE_MISSING_HOLD")?)?!=i as u64+1{return Err("SEQUENCE_MISMATCH_HOLD".into())}
  let nonce=field(l,"challenge").ok_or("NONCE_MISSING_HOLD")?;
  let old379=field(l,"prior_pin384").ok_or("PRIOR_HISTORY_HOLD")?;
  let next384=field(l,"successor_pin384").ok_or("NEXT_HISTORY_HOLD")?;
  let old381=field(l,"prior_pin386").ok_or("PRIOR_ARCHIVE_HOLD")?;
  let next386=field(l,"successor_pin386").ok_or("NEXT_ARCHIVE_HOLD")?;
  let ha=field(l,"claim_a_sha256").ok_or("CLAIM_A_HOLD")?;
  let hb=field(l,"claim_b_sha256").ok_or("CLAIM_B_HOLD")?;
  if ![nonce,old379,next384,old381,next386,ha,hb].iter().all(|s|hex(s))||ha==hb{
   return Err("HISTORICAL_ROW_FIELDS_HOLD".into())}
  for(role,pin,receipt_digest) in [("a",&a[7],ha),("b",&a[8],hb)]{
   let c=signed(dir,i+1,role,pin,receipt_digest)?;
   if c.nonce!=nonce||c.prior384!=old379||c.next384!=next384||
    c.prior386!=old381||c.next386!=next386||
    c.root!=a[5]||c.enrollment!=a[6]||c.prior==0||c.successor<=c.prior{
    return Err("HISTORICAL_SIGNED_CONTEXT_CHANGED_HOLD".into())}
  }
 }
 if original!=read(Path::new(&a[2]),CAP)?||checkpoint!=read(Path::new(&a[3]),2048)?{
  return Err("HISTORICAL_SOURCE_RACE_HOLD".into())}
 Ok(format!("SAPPHON390|1|assessment=COMPLETE_CROSS_SESSION_CLAIM_ED25519_REVERIFICATION_HOLD|historical_challenges={}|reverified_signatures={}|retrieval=SOURCE_OWNED_LOCAL_CLAIM_ARCHIVE|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",lines.len(),lines.len()*2))
}
fn main(){let a:Vec<_>=env::args().collect();match verify(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha256_vector(){assert_eq!(digest(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn canonical_historical_claim(){let t=format!("SAPPHON388CUSTODY|1|custodian={}|challenge={}|prior_pin384={}|successor_pin384={}|prior_pin386={}|successor_pin386={}|root={}|enrollment367={}|prior_challenges=1|successor_challenges=2|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64),"f".repeat(64),"1".repeat(64),"2".repeat(64));assert!(claim(t.as_bytes()).is_ok());assert!(claim(t.replace("decision=HOLD","decision=PASS").as_bytes()).is_err());}
}