//! SAPPHON-374 — independently administered custody: NOT DEMONSTRATED.
//! Cryptographic challenge-response is checked against an immutable-in-claim
//! caller-held archive pin. Local fixture custody and signing keys are NOT
//! outside custody. Every successful comparison remains HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn is_hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn digest(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !is_hex(h){return Err("SHA_FORMAT_HOLD".into())}Ok(h.into())
}
fn read(p:&Path,max:u64)->Result<Vec<u8>,String>{
 let meta=fs::symlink_metadata(p).map_err(|_|"CUSTODY_EVIDENCE_UNAVAILABLE_HOLD")?;
 if !meta.is_file()||meta.file_type().is_symlink()||meta.len()>max{return Err("CUSTODY_EVIDENCE_TYPE_HOLD".into())}
 let mut b=Vec::new();File::open(p).map_err(|_|"CUSTODY_EVIDENCE_OPEN_HOLD")?.take(max+1).read_to_end(&mut b).map_err(|_|"CUSTODY_EVIDENCE_READ_HOLD")?;
 if b.len() as u64>max{return Err("CUSTODY_EVIDENCE_LIMIT_HOLD".into())}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{s.split('|').find_map(|v|v.strip_prefix(&format!("{k}=")))}
fn number(v:&str)->Result<u64,String>{let n=v.parse::<u64>().map_err(|_|"NONCANONICAL_NUMBER_HOLD")?;if n.to_string()!=v||n==0{return Err("NONCANONICAL_NUMBER_HOLD".into())}Ok(n)}
#[derive(Clone)]
struct Response{custodian:String,challenge:String,archive:String,history:String,root:String,enrollment:String,records:u64}
fn parse(raw:&[u8])->Result<Response,String>{
 let t=std::str::from_utf8(raw).map_err(|_|"RESPONSE_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("RESPONSE_LINES_HOLD".into())}
 let l=t.trim_end_matches('\n');
 let r=Response{
 custodian:field(l,"custodian").ok_or("RESPONSE_CUSTODIAN_HOLD")?.into(),
 challenge:field(l,"challenge").ok_or("RESPONSE_CHALLENGE_HOLD")?.into(),
 archive:field(l,"archive373_sha256").ok_or("RESPONSE_ARCHIVE_HOLD")?.into(),
 history:field(l,"anchor371_sha256").ok_or("RESPONSE_HISTORY_HOLD")?.into(),
 root:field(l,"root").ok_or("RESPONSE_ROOT_HOLD")?.into(),
 enrollment:field(l,"enrollment367").ok_or("RESPONSE_ENROLLMENT_HOLD")?.into(),
 records:number(field(l,"records").ok_or("RESPONSE_RECORDS_HOLD")?)?
 };
 if ![&r.custodian,&r.challenge,&r.archive,&r.history,&r.root,&r.enrollment].iter().all(|x|is_hex(x)){
  return Err("RESPONSE_FIELDS_HOLD".into())}
 let expected=format!("SAPPHON374CUSTODY|1|custodian={}|challenge={}|archive373_sha256={}|anchor371_sha256={}|root={}|enrollment367={}|records={}|retention=CLAIMED_NOT_INDEPENDENTLY_VERIFIED|transport=LOCAL_FILE_FIXTURE|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",r.custodian,r.challenge,r.archive,r.history,r.root,r.enrollment,r.records);
 if t!=expected{return Err("RESPONSE_NONCANONICAL_HOLD".into())}Ok(r)
}
fn signed(doc:&Path,sig:&Path,pubkey:&Path,expected_pin:&str)->Result<Response,String>{
 if !is_hex(expected_pin){return Err("PUBKEY_PIN_INVALID_HOLD".into())}
 let key=read(pubkey,4096)?;if digest(&key)?!=expected_pin{return Err("PUBKEY_SUBSTITUTION_HOLD".into())}
 let signature=read(sig,128)?;if signature.len()!=64{return Err("ED25519_SIGNATURE_SIZE_HOLD".into())}
 let content=read(doc,2048)?;let claim=parse(&content)?;
 if claim.custodian!=expected_pin{return Err("CUSTODIAN_NOT_ENROLLED_HOLD".into())}
 let output=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(pubkey)
 .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig)
 .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("ED25519_SIGNATURE_INVALID_HOLD".into())}
 if key!=read(pubkey,4096)?||signature!=read(sig,128)?||content!=read(doc,2048)?{
  return Err("SIGNED_RESPONSE_RACE_HOLD".into())}
 Ok(claim)
}
fn reconcile(a:&Response,b:&Response)->Result<(),String>{
 if a.custodian==b.custodian{return Err("DUPLICATE_CUSTODIAN_HOLD".into())}
 if a.challenge!=b.challenge||a.archive!=b.archive||a.history!=b.history||
 a.root!=b.root||a.enrollment!=b.enrollment||a.records!=b.records{
  return Err("SIGNED_CUSTODIAN_EQUIVOCATION_HOLD".into())}Ok(())
}
fn verify(a:&[String])->Result<String,String>{
 // verify <history371> <checkpoint371> <fixed_history_pin> <root> <enroll367>
 // <custodianA> <custodianB> <rust373> <rust372> <rust371>
 // <archive_dir> <records> <manifest373> <fixed_manifest_pin> <challenge>
 // <responseA> <signatureA> <publicA> <responseB> <signatureB> <publicB>
 if a.len()!=23{return Err("VERIFY_ARGUMENTS_HOLD".into())}
 if ![&a[4],&a[5],&a[6],&a[7],&a[8],&a[15],&a[16]].iter().all(|v|is_hex(v))||
 a[7]==a[8]{return Err("EXPECTED_TRUST_PINS_HOLD".into())}
 let records=number(&a[13])?;
 let x=signed(Path::new(&a[17]),Path::new(&a[18]),Path::new(&a[19]),&a[7])?;
 let y=signed(Path::new(&a[20]),Path::new(&a[21]),Path::new(&a[22]),&a[8])?;
 reconcile(&x,&y)?;
 if x.challenge!=a[16]||x.archive!=a[15]||x.history!=a[4]||
 x.root!=a[5]||x.enrollment!=a[6]||x.records!=records{
  return Err("ORIGINAL_CHALLENGE_OR_CUSTODY_CONTEXT_HOLD".into())}
 let manifest=read(Path::new(&a[14]),8*1024*1024)?;
 if digest(&manifest)?!=a[15]{return Err("FROZEN_MANIFEST_PIN_CHANGED_HOLD".into())}
 let original_history=read(Path::new(&a[2]),8*1024*1024)?;
 let original_anchor=read(Path::new(&a[3]),2048)?;
 let o=Command::new(&a[9]).arg("verify").args([
 &a[2],&a[3],&a[4],&a[5],&a[6],&a[7],&a[8],
 &a[10],&a[11],&a[12],&a[13],&a[14],&a[15]
 ]).output().map_err(|_|"NATIVE373_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE373_HISTORICAL_ARCHIVE_REJECTED_HOLD".into())}
 let proof=String::from_utf8(o.stdout).map_err(|_|"NATIVE373_PROOF_UTF8_HOLD")?;
 if proof.lines().count()!=1||
 !proof.starts_with("SAPPHON373|1|assessment=FROZEN_ARCHIVE_AND_ALL_ED25519_RECEIPTS_HOLD|")||
 !proof.contains(&format!("|historical_records={records}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|v|proof.contains(v)){
 return Err("NATIVE373_CONSTITUTION_HOLD".into())}
 if manifest!=read(Path::new(&a[14]),8*1024*1024)?||
 original_history!=read(Path::new(&a[2]),8*1024*1024)?||
 original_anchor!=read(Path::new(&a[3]),2048)?{
 return Err("HISTORICAL_SNAPSHOT_CHANGED_HOLD".into())}
 Ok(format!("SAPPHON374|1|assessment=TWO_SIGNED_CUSTODIAN_CHALLENGES_WITH_FROZEN_ARCHIVE_HOLD|historical_records={records}|cryptographic_custodians=2|historical_retention=LOCAL_ONLY|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn compare(a:&[String])->Result<String,String>{
 if a.len()!=10{return Err("COMPARE_ARGUMENTS_HOLD".into())}
 let x=signed(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),&a[5])?;
 let y=signed(Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),&a[9])?;
 reconcile(&x,&y)?;
 Ok("SAPPHON374|1|comparison=SIGNED_CUSTODIAN_CHALLENGE_AGREEMENT_HOLD|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw".into())
}
fn run(a:&[String])->Result<String,String>{match a.get(1).map(String::as_str){
 Some("verify")=>verify(a),Some("compare")=>compare(a),
 _=>Err("USAGE verify <history371> <checkpoint371> <fixed_history_pin> <root> <enroll367> <custodianA> <custodianB> <rust373> <rust372> <rust371> <archive_dir> <records> <manifest373> <fixed_manifest_pin> <fresh_challenge> <responseA> <sigA> <pubA> <responseB> <sigB> <pubB> | compare <responseA> <sigA> <pubA> <pinA> <responseB> <sigB> <pubB> <pinB>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn receipt()->String{format!("SAPPHON374CUSTODY|1|custodian={}|challenge={}|archive373_sha256={}|anchor371_sha256={}|root={}|enrollment367={}|records=2|retention=CLAIMED_NOT_INDEPENDENTLY_VERIFIED|transport=LOCAL_FILE_FIXTURE|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64),"f".repeat(64))}
 #[test]fn sha256_vector(){assert_eq!(digest(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn canonical_response(){assert!(parse(receipt().as_bytes()).is_ok());assert!(parse(receipt().replace("records=2","records=02").as_bytes()).is_err());assert!(parse(receipt().replace("decision=HOLD","decision=PASS").as_bytes()).is_err());}
 #[test]fn signed_disagreement(){let x=parse(receipt().as_bytes()).unwrap();let mut y=x.clone();y.custodian="9".repeat(64);y.archive="8".repeat(64);assert!(reconcile(&x,&y).is_err());}
}