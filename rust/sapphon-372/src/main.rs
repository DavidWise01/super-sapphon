//! SAPPHON-372: historical receipt recovery with per-epoch Ed25519 re-verification.
//! Source-owned archive and original checkpoint pins are not independent custody.
//! All successful outputs are comparison-only HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const MAX:u64=8*1024*1024;
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(raw:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(raw).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let output=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let token=output.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(token){return Err("SHA_FORMAT_HOLD".into())}Ok(token.to_owned())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"HISTORICAL_EVIDENCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("HISTORICAL_EVIDENCE_TYPE_HOLD".into())}
 let mut b=Vec::new();File::open(p).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("EVIDENCE_CAP_HOLD".into())}Ok(b)
}
fn f<'a>(l:&'a str,k:&str)->Option<&'a str>{l.split('|').find_map(|s|s.strip_prefix(&format!("{k}=")))}
fn number(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"NUMBER_FORMAT_HOLD")?;if n.to_string()!=s{return Err("NUMBER_NONCANONICAL_HOLD".into())}Ok(n)}
fn evidence(dir:&Path,i:usize,role:&str,suffix:&str)->PathBuf{dir.join(format!("{i:06}.{role}.{suffix}"))}
struct Receipt{custodian:String,challenge:String,epochs:u64,checkpoint:String,root:String,enrollment:String,ca:String,cb:String}
fn parse_receipt(raw:&[u8])->Result<Receipt,String>{
 let t=std::str::from_utf8(raw).map_err(|_|"RECEIPT_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("RECEIPT_LINES_HOLD".into())}
 let line=t.trim_end_matches('\n');
 let v=Receipt{custodian:f(line,"custodian").ok_or("CUSTODIAN_MISSING_HOLD")?.into(),
 challenge:f(line,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.into(),
 epochs:number(f(line,"epochs").ok_or("EPOCHS_MISSING_HOLD")?)?,
 checkpoint:f(line,"anchor369_sha256").ok_or("CHECKPOINT_MISSING_HOLD")?.into(),
 root:f(line,"root").ok_or("ROOT_MISSING_HOLD")?.into(),
 enrollment:f(line,"enrollment367").ok_or("ENROLLMENT_MISSING_HOLD")?.into(),
 ca:f(line,"custodian_a").ok_or("A_MISSING_HOLD")?.into(),
 cb:f(line,"custodian_b").ok_or("B_MISSING_HOLD")?.into()};
 if ![&v.custodian,&v.challenge,&v.checkpoint,&v.root,&v.enrollment,&v.ca,&v.cb].iter().all(|x|hex(x))||
 v.ca==v.cb||(v.custodian!=v.ca&&v.custodian!=v.cb){return Err("RECEIPT_IDENTITY_HOLD".into())}
 let expected=format!("SAPPHON370FINALITY|1|custodian={}|challenge={}|epochs={}|anchor369_sha256={}|root={}|enrollment367={}|custodian_a={}|custodian_b={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",v.custodian,v.challenge,v.epochs,v.checkpoint,v.root,v.enrollment,v.ca,v.cb);
 if t!=expected{return Err("RECEIPT_CANONICAL_HOLD".into())}Ok(v)
}
fn authenticate(doc:&Path,sig:&Path,pubkey:&Path,expected:&str,digest:&str)->Result<Receipt,String>{
 let kb=read(pubkey,4096)?;if hash(&kb)?!=expected{return Err("HISTORICAL_PUBKEY_SUBSTITUTION_HOLD".into())}
 let sb=read(sig,128)?;if sb.len()!=64{return Err("HISTORICAL_SIGNATURE_LENGTH_HOLD".into())}
 let rb=read(doc,2048)?;if hash(&rb)?!=digest{return Err("HISTORICAL_RECEIPT_SUBSTITUTION_HOLD".into())}
 let r=parse_receipt(&rb)?;if r.custodian!=expected{return Err("HISTORICAL_SIGNER_MISMATCH_HOLD".into())}
 let status=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(pubkey)
 .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig)
 .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !status.status.success(){return Err("HISTORICAL_SIGNATURE_INVALID_HOLD".into())}
 if rb!=read(doc,2048)?||sb!=read(sig,128)?||kb!=read(pubkey,4096)?{return Err("EVIDENCE_CHANGED_DURING_VERIFY_HOLD".into())}Ok(r)
}
fn run(a:&[String])->Result<String,String>{
 // verify <history371> <anchor371> <outside_pin> <root> <enrollment367>
 // <custA> <custB> <rust371> <archive_directory> <minimum_records>
 if a.get(1).map(String::as_str)!=Some("verify")||a.len()!=12{return Err("USAGE verify <history371> <anchor371> <fixed_outside_pin> <root> <enrollment367> <custodianA> <custodianB> <rust371> <historical_receipt_archive_directory> <minimum_records>".into())}
 if ![&a[4],&a[5],&a[6],&a[7],&a[8]].iter().all(|s|hex(s))||a[7]==a[8]{return Err("FROZEN_EXPECTATIONS_HOLD".into())}
 let minimum=usize::try_from(number(&a[11])?).map_err(|_|"MINIMUM_OVERFLOW_HOLD")?;
 let dir=Path::new(&a[10]);let metadata=fs::symlink_metadata(dir).map_err(|_|"ARCHIVE_UNAVAILABLE_HOLD")?;
 if !metadata.is_dir()||metadata.file_type().is_symlink(){return Err("ARCHIVE_DIRECTORY_UNSAFE_HOLD".into())}
 let history=read(Path::new(&a[2]),MAX)?;
 let text=std::str::from_utf8(&history).map_err(|_|"HISTORY_UTF8_HOLD")?;
 if !text.ends_with('\n'){return Err("HISTORY_TRUNCATED_HOLD".into())}
 let first=text.lines().next().ok_or("HISTORY_EMPTY_HOLD")?;
 let expected_genesis=format!("SAPPHON371REGISTRY|1|root={}|enrollment367={}|custodian_a={}|custodian_b={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",&a[5],&a[6],&a[7],&a[8]);
 if first!=expected_genesis{return Err("HISTORICAL_ENROLLMENT_MISMATCH_HOLD".into())}
 let rows:Vec<&str>=text.lines().skip(1).collect();
 if rows.len()<minimum||rows.len()>8192{return Err("HISTORY_HIGHWATER_OR_CAPACITY_HOLD".into())}
 let checkpoint=read(Path::new(&a[3]),2048)?;
 if hash(&checkpoint)?!=a[4]{return Err("FROZEN_OUTSIDE_PIN_MISMATCH_HOLD".into())}
 let cpt=std::str::from_utf8(&checkpoint).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !cpt.ends_with('\n')||cpt.lines().count()!=2{return Err("CHECKPOINT_FORMAT_HOLD".into())}
 let pinned=usize::try_from(number(f(cpt.lines().next().ok_or("CHECKPOINT_EMPTY_HOLD")?,"records").ok_or("CHECKPOINT_HIGHWATER_HOLD")?)?).map_err(|_|"PIN_HIGHWATER_OVERFLOW_HOLD")?;
 if pinned<minimum||pinned>rows.len(){return Err("CHECKPOINT_HIGHWATER_MISSING_HOLD".into())}
 let local=Command::new(&a[9]).arg("audit").args([&a[2],&a[5],&a[6],&a[7],&a[8]])
 .output().map_err(|_|"NATIVE371_AUDIT_UNAVAILABLE_HOLD")?;
 if !local.status.success(){return Err("NATIVE371_HISTORY_AUDIT_HOLD".into())}
 let comparison=Command::new(&a[9]).arg("compare").args([&a[2],&a[3],&a[4],&a[7],&a[8]])
 .output().map_err(|_|"NATIVE371_COMPARE_UNAVAILABLE_HOLD")?;
 if !comparison.status.success(){return Err("NATIVE371_FIXED_PIN_REJECTED_HOLD".into())}
 let proof=String::from_utf8(comparison.stdout).map_err(|_|"PROOF_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON371|1|assessment=PINNED_CUSTODIAN_FINALITY_PREFIX_HOLD|")||
 !proof.contains(&format!("|pinned_records={pinned}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|v|proof.contains(v)){return Err("NATIVE371_BOUNDARY_HOLD".into())}
 let mut previous_epoch=0;
 for (offset,row) in rows.iter().enumerate(){
  let i=offset+1;
  if number(f(row,"sequence").ok_or("SEQUENCE_MISSING_HOLD")?)?!=i as u64{return Err("ROW_SEQUENCE_HOLD".into())}
  let epoch=number(f(row,"epochs").ok_or("ROW_EPOCH_MISSING_HOLD")?)?;
  if epoch<=previous_epoch{return Err("ROW_EPOCH_ORDER_HOLD".into())}previous_epoch=epoch;
  let nonce=f(row,"challenge").ok_or("ROW_CHALLENGE_MISSING_HOLD")?;
  let anchor=f(row,"checkpoint369_sha256").ok_or("ROW_ANCHOR_MISSING_HOLD")?;
  let ha=f(row,"claim_a_sha256").ok_or("CLAIM_A_DIGEST_MISSING_HOLD")?;
  let hb=f(row,"claim_b_sha256").ok_or("CLAIM_B_DIGEST_MISSING_HOLD")?;
  if ![nonce,anchor,ha,hb].iter().all(|v|hex(v))||ha==hb{return Err("ROW_INVALID_HOLD".into())}
  for (role,expected,digest) in [("a",&a[7],ha),("b",&a[8],hb)]{
   let doc=evidence(dir,i,role,"receipt");
   let sig=evidence(dir,i,role,"sig");
   let key=evidence(dir,i,role,"pub");
   let receipt=authenticate(&doc,&sig,&key,expected,digest)?;
   if receipt.challenge!=nonce||receipt.epochs!=epoch||receipt.checkpoint!=anchor||
   receipt.root!=a[5]||receipt.enrollment!=a[6]||
   receipt.ca!=a[7]||receipt.cb!=a[8]{return Err("HISTORICAL_SIGNATURE_CONTEXT_CONFLICT_HOLD".into())}
  }
 }
 if history!=read(Path::new(&a[2]),MAX)?||checkpoint!=read(Path::new(&a[3]),2048)?{
  return Err("HISTORICAL_SNAPSHOT_CHANGED_HOLD".into())}
 Ok(format!("SAPPHON372|1|assessment=COMPLETE_REVERIFIED_ED25519_CUSTODY_HISTORY_HOLD|historical_records={}|pinned_records={pinned}|signature_checks={}|historical_retrieval=LOCAL_ARCHIVE_ONLY|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len(),rows.len()*2))
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn number_canonical(){assert_eq!(number("12").unwrap(),12);assert!(number("012").is_err());}
 #[test]fn receipt_is_hold(){let t=format!("SAPPHON370FINALITY|1|custodian={}|challenge={}|epochs=1|anchor369_sha256={}|root={}|enrollment367={}|custodian_a={}|custodian_b={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64),"a".repeat(64),"f".repeat(64));assert!(parse_receipt(t.as_bytes()).is_ok());assert!(parse_receipt(t.replace("decision=HOLD","decision=PASS").as_bytes()).is_err());}
}