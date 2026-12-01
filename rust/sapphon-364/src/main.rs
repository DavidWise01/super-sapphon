//! SAPPHON-364: two signed historical revocation checkpoints, independently pinned in claim only.
//! Source-owned CI cannot demonstrate independent custody. All outcomes HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(bytes).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let text=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let value=text.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(value){return Err("SHA_FORMAT_HOLD".into())}Ok(value.into())
}
fn read(p:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"EVIDENCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("EVIDENCE_TYPE_HOLD".into())}
 let mut b=Vec::new();File::open(p).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut b).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if b.len() as u64>limit{return Err("EVIDENCE_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(l:&'a str,k:&str)->Option<&'a str>{l.split('|').find_map(|p|p.strip_prefix(&format!("{k}=")))}
fn decimal(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"NONCANONICAL_NUMBER_HOLD")?;if n.to_string()!=s{return Err("NONCANONICAL_NUMBER_HOLD".into())}Ok(n)}
#[derive(Clone)]
struct Claim{signer:String,challenge:String,revocations:u64,checkpoint:String,root:String,enrollment:String}
fn parse(raw:&[u8])->Result<Claim,String>{
 let text=std::str::from_utf8(raw).map_err(|_|"RECEIPT_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=1{return Err("RECEIPT_LINES_HOLD".into())}
 let l=text.trim_end_matches('\n');
 let signer=field(l,"signer").ok_or("SIGNER_MISSING_HOLD")?.to_string();
 let challenge=field(l,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.to_string();
 let revocations=decimal(field(l,"revocations").ok_or("HIGHWATER_MISSING_HOLD")?)?;
 let checkpoint=field(l,"checkpoint_sha256").ok_or("CHECKPOINT_MISSING_HOLD")?.to_string();
 let root=field(l,"root").ok_or("ROOT_MISSING_HOLD")?.to_string();
 let enrollment=field(l,"enrollment_sha256").ok_or("ENROLLMENT_MISSING_HOLD")?.to_string();
 if ![&signer,&challenge,&checkpoint,&root,&enrollment].iter().all(|s|hex(s)){return Err("INVALID_RECEIPT_FIELDS_HOLD".into())}
 let expected=format!("SAPPHON364WITNESS|1|signer={signer}|challenge={challenge}|revocations={revocations}|checkpoint_sha256={checkpoint}|root={root}|enrollment_sha256={enrollment}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if text!=expected{return Err("NONCANONICAL_RECEIPT_HOLD".into())}
 Ok(Claim{signer,challenge,revocations,checkpoint,root,enrollment})
}
fn verify_signature(doc:&Path,sig:&Path,pubkey:&Path,pin:&str)->Result<Claim,String>{
 if !hex(pin){return Err("PUBKEY_PIN_FORMAT_HOLD".into())}
 let key=read(pubkey,4096)?;if hash(&key)?!=pin{return Err("PUBKEY_SUBSTITUTION_HOLD".into())}
 let signature=read(sig,128)?;if signature.len()!=64{return Err("ED25519_SIGNATURE_SIZE_HOLD".into())}
 let bytes=read(doc,2048)?;let claim=parse(&bytes)?;
 if claim.signer!=pin{return Err("SIGNER_IDENTITY_HOLD".into())}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(pubkey).arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("ED25519_REJECTED_HOLD".into())}
 if key!=read(pubkey,4096)?||signature!=read(sig,128)?||bytes!=read(doc,2048)?{return Err("SIGNATURE_EVIDENCE_RACE_HOLD".into())}
 Ok(claim)
}
fn reconcile(a:&Claim,b:&Claim)->Result<(),String>{
 if a.signer==b.signer{return Err("SAME_SIGNER_HOLD".into())}
 if a.challenge!=b.challenge||a.root!=b.root||a.enrollment!=b.enrollment{return Err("INCOMPARABLE_WITNESS_CONTEXT_HOLD".into())}
 if a.revocations!=b.revocations||a.checkpoint!=b.checkpoint{return Err("SIGNED_WITNESS_EQUIVOCATION_HOLD".into())}Ok(())
}
fn verify(a:&[String])->Result<String,String>{
 // verify <registry363> <checkpoint363> <outside_pin> <original_root> <enrollment>
 // <native363> <challenge> <minimum_revocations> <receiptA> <sigA> <pubA> <pinA>
 // <receiptB> <sigB> <pubB> <pinB>
 if a.len()!=18{return Err("VERIFY_ARGUMENTS_HOLD".into())}
 let x=verify_signature(Path::new(&a[10]),Path::new(&a[11]),Path::new(&a[12]),&a[13])?;
 let y=verify_signature(Path::new(&a[14]),Path::new(&a[15]),Path::new(&a[16]),&a[17])?;
 reconcile(&x,&y)?;
 if ![&a[4],&a[5],&a[6],&a[8]].iter().all(|s|hex(s)){return Err("EXPECTED_PINS_HOLD".into())}
 let min=decimal(&a[9])?;
 if x.challenge!=a[8]||x.root!=a[5]||x.enrollment!=a[6]||x.revocations<min{return Err("EXPECTED_HISTORY_OR_HIGHWATER_HOLD".into())}
 let cp=read(Path::new(&a[3]),2048)?;
 if hash(&cp)?!=a[4]||x.checkpoint!=a[4]{return Err("ORIGINAL_CHECKPOINT_PIN_HOLD".into())}
 let t=std::str::from_utf8(&cp).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into())}
 let l=t.lines().next().ok_or("CHECKPOINT_MISSING_HOLD")?;
 if decimal(field(l,"revocations").ok_or("CHECKPOINT_HIGHWATER_HOLD")?)?!=x.revocations||
  field(l,"root")!=Some(x.root.as_str())||field(l,"enrollment_sha256")!=Some(x.enrollment.as_str()){
  return Err("SIGNED_HISTORICAL_CONTEXT_HOLD".into())}
 let out=Command::new(&a[7]).arg("compare").args([&a[2],&a[3],&a[4],&a[5],&a[6]]).output().map_err(|_|"NATIVE363_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE363_HISTORY_REJECTED_HOLD".into())}
 let proof=String::from_utf8(out.stdout).map_err(|_|"NATIVE363_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON363|1|comparison=FIXED_PIN_REVOCATION_PREFIX_HOLD|")||
 !proof.contains(&format!("|pinned_revocations={}|",x.revocations))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|s|proof.contains(s)){
  return Err("NATIVE363_BOUNDARY_HOLD".into())}
 if cp!=read(Path::new(&a[3]),2048)?{return Err("CHECKPOINT_RACE_HOLD".into())}
 Ok(format!("SAPPHON364|1|assessment=TWO_SIGNED_REVOCATION_CHECKPOINTS_HOLD|pinned_revocations={}|cryptographic_signers=2|outside_pin=CALLER_SUPPLIED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",x.revocations))
}
fn compare(a:&[String])->Result<String,String>{
 if a.len()!=10{return Err("COMPARE_ARGUMENTS_HOLD".into())}
 let x=verify_signature(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),&a[5])?;
 let y=verify_signature(Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),&a[9])?;
 reconcile(&x,&y)?;
 Ok("SAPPHON364|1|assessment=SIGNED_REVOCATION_CLAIMS_MATCH_HOLD|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw".into())
}
fn run(a:&[String])->Result<String,String>{match a.get(1).map(String::as_str){
 Some("verify")=>verify(a),Some("compare")=>compare(a),
 _=>Err("USAGE verify <registry363> <checkpoint363> <fixed_outside_pin> <original_root> <enrollment> <rust363> <challenge> <minimum_revocations> <receiptA> <signatureA> <pubA> <pubpinA> <receiptB> <signatureB> <pubB> <pubpinB> | compare <receiptA> <signatureA> <pubA> <pinA> <receiptB> <signatureB> <pubB> <pinB>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn claim()->String{format!("SAPPHON364WITNESS|1|signer={}|challenge={}|revocations=1|checkpoint_sha256={}|root={}|enrollment_sha256={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64))}
 #[test]fn sha_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn canonical_receipt(){assert!(parse(claim().as_bytes()).is_ok());assert!(parse(claim().replace("revocations=1","revocations=01").as_bytes()).is_err());assert!(parse(claim().replace("decision=HOLD","decision=PASS").as_bytes()).is_err())}
 #[test]fn contradictory_claims(){let a=parse(claim().as_bytes()).unwrap();let mut b=a.clone();b.signer="f".repeat(64);b.checkpoint="9".repeat(64);assert!(reconcile(&a,&b).is_err())}
}