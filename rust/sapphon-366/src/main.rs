//! SAPPHON-366 — dual-signed witness-history finality challenge.
//! Two Ed25519 keys and caller-supplied historical pins do NOT prove outside custody.
//! All valid comparisons terminate in HOLD; no admission, winner or recovery.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut child=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 child.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(bytes).map_err(|_|"SHA_WRITE_HOLD")?;
 let out=child.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !out.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let s=String::from_utf8(out.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let digest=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(digest){return Err("SHA_FORMAT_HOLD".into())}
 Ok(digest.to_string())
}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"EVIDENCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("EVIDENCE_TYPE_SIZE_HOLD".into())}
 let mut data=Vec::new();
 File::open(path).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut data).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if data.len() as u64>cap{return Err("EVIDENCE_CAP_HOLD".into())}Ok(data)
}
fn field<'a>(line:&'a str,k:&str)->Option<&'a str>{line.split('|').find_map(|p|p.strip_prefix(&format!("{k}=")))}
fn number(s:&str)->Result<u64,String>{
 let n=s.parse::<u64>().map_err(|_|"NONCANONICAL_NUMBER_HOLD")?;
 if n.to_string()!=s{return Err("NONCANONICAL_NUMBER_HOLD".into())}Ok(n)
}
#[derive(Clone)]
struct Claim{
 signer:String,challenge:String,sessions:u64,revocations:String,anchor:String,
 root:String,enrollment:String,witness_a:String,witness_b:String
}
fn parse(bytes:&[u8])->Result<Claim,String>{
 let text=std::str::from_utf8(bytes).map_err(|_|"CLAIM_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=1{return Err("CLAIM_LINES_HOLD".into())}
 let line=text.trim_end_matches('\n');
 let signer=field(line,"signer").ok_or("SIGNER_MISSING_HOLD")?.to_string();
 let challenge=field(line,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.to_string();
 let sessions=number(field(line,"sessions").ok_or("SESSIONS_MISSING_HOLD")?)?;
 let revocations=field(line,"revocations").ok_or("REVOCATIONS_MISSING_HOLD")?.to_string();
 let anchor=field(line,"anchor365_sha256").ok_or("ANCHOR_MISSING_HOLD")?.to_string();
 let root=field(line,"root").ok_or("ROOT_MISSING_HOLD")?.to_string();
 let enrollment=field(line,"enrollment_sha256").ok_or("ENROLLMENT_MISSING_HOLD")?.to_string();
 let witness_a=field(line,"witness_a").ok_or("WITNESS_A_MISSING_HOLD")?.to_string();
 let witness_b=field(line,"witness_b").ok_or("WITNESS_B_MISSING_HOLD")?.to_string();
 if ![&signer,&challenge,&anchor,&root,&enrollment,&witness_a,&witness_b].iter().all(|s|hex(s))||
   witness_a==witness_b||root==signer||
   (revocations!="NONE"&&number(&revocations).is_err())||
   (sessions==0&&revocations!="NONE")||(sessions>0&&revocations=="NONE"){
  return Err("CLAIM_FIELDS_INVALID_HOLD".into())}
 let expected=format!("SAPPHON366FINALITY|1|signer={signer}|challenge={challenge}|sessions={sessions}|revocations={revocations}|anchor365_sha256={anchor}|root={root}|enrollment_sha256={enrollment}|witness_a={witness_a}|witness_b={witness_b}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if text!=expected{return Err("CLAIM_NONCANONICAL_HOLD".into())}
 Ok(Claim{signer,challenge,sessions,revocations,anchor,root,enrollment,witness_a,witness_b})
}
fn signed(doc:&Path,sig:&Path,key:&Path,pin:&str)->Result<Claim,String>{
 if !hex(pin){return Err("PUBKEY_PIN_INVALID_HOLD".into())}
 let kb=read(key,4096)?;if sha(&kb)?!=pin{return Err("PUBKEY_SUBSTITUTION_HOLD".into())}
 let sb=read(sig,128)?;if sb.len()!=64{return Err("ED25519_SIGNATURE_SIZE_HOLD".into())}
 let db=read(doc,2048)?;let claim=parse(&db)?;
 if claim.signer!=pin{return Err("SIGNER_IDENTITY_MISMATCH_HOLD".into())}
 let result=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key)
  .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig)
  .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !result.status.success(){return Err("ED25519_INVALID_SIGNATURE_HOLD".into())}
 if kb!=read(key,4096)?||sb!=read(sig,128)?||db!=read(doc,2048)?{return Err("SIGNED_EVIDENCE_CHANGED_HOLD".into())}Ok(claim)
}
fn reconcile(a:&Claim,b:&Claim)->Result<(),String>{
 if a.signer==b.signer{return Err("REPEATED_SIGNER_HOLD".into())}
 if a.challenge!=b.challenge||a.root!=b.root||a.enrollment!=b.enrollment||
 a.witness_a!=b.witness_a||a.witness_b!=b.witness_b{return Err("INCOMPATIBLE_SIGNED_CONTEXT_HOLD".into())}
 if a.sessions!=b.sessions||a.revocations!=b.revocations||a.anchor!=b.anchor{
  return Err("SIGNED_HISTORICAL_FINALITY_CONFLICT_HOLD".into())}Ok(())
}
fn compare(a:&[String])->Result<String,String>{
 if a.len()!=10{return Err("COMPARE_ARGUMENTS_HOLD".into())}
 let first=signed(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),&a[5])?;
 let second=signed(Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),&a[9])?;
 reconcile(&first,&second)?;
 Ok("SAPPHON366|1|comparison=TWO_SIGNED_FINALITY_CLAIMS_MATCH_HOLD|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw".into())
}
fn verify(a:&[String])->Result<String,String>{
 // verify <history365> <checkpoint365> <fixed_checkpoint_sha256> <original_root> <enrollment_sha256>
 // <witnessA> <witnessB> <rust365> <challenge> <min_sessions>
 // <claimA> <sigA> <pubA> <pinA> <claimB> <sigB> <pubB> <pinB>
 if a.len()!=20{return Err("VERIFY_ARGUMENTS_HOLD".into())}
 let first=signed(Path::new(&a[12]),Path::new(&a[13]),Path::new(&a[14]),&a[15])?;
 let second=signed(Path::new(&a[16]),Path::new(&a[17]),Path::new(&a[18]),&a[19])?;
 reconcile(&first,&second)?;
 if ![&a[4],&a[5],&a[6],&a[7],&a[10]].iter().all(|s|hex(s))||
  first.root!=a[5]||first.enrollment!=a[6]||first.witness_a!=a[7]||first.witness_b!=a[8]||
  first.challenge!=a[10]||first.sessions<number(&a[11])?{
  return Err("EXPECTED_ENROLLMENT_OR_HIGHWATER_HOLD".into())}
 let checkpoint=read(Path::new(&a[3]),2048)?;
 if sha(&checkpoint)?!=a[4]||first.anchor!=a[4]{return Err("HISTORICAL_OUTSIDE_PIN_MISMATCH_HOLD".into())}
 let t=std::str::from_utf8(&checkpoint).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into())}
 let header=t.lines().next().ok_or("CHECKPOINT_EMPTY_HOLD")?;
 let rotations=field(header,"revocations").ok_or("CHECKPOINT_REVOCATIONS_HOLD")?;
 if number(field(header,"sessions").ok_or("CHECKPOINT_SESSIONS_HOLD")?)?!=first.sessions||
  rotations!=first.revocations||field(header,"root")!=Some(a[5].as_str())||
  field(header,"enrollment_sha256")!=Some(a[6].as_str())||
  field(header,"witness_a")!=Some(a[7].as_str())||
  field(header,"witness_b")!=Some(a[8].as_str()){
  return Err("CHECKPOINT_ANCESTRY_MISMATCH_HOLD".into())}
 let before=read(Path::new(&a[2]),8*1024*1024)?;
 let output=Command::new(&a[9]).arg("compare")
  .args([&a[2],&a[3],&a[4],&a[7],&a[8]])
  .output().map_err(|_|"NATIVE365_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("NATIVE365_REJECTED_HOLD".into())}
 let proof=String::from_utf8(output.stdout).map_err(|_|"NATIVE365_UTF8_HOLD")?;
 if proof.lines().count()!=1||
  !proof.starts_with("SAPPHON365|1|assessment=PINNED_CROSS_SESSION_WITNESS_FINALITY_HOLD|")||
  !proof.contains(&format!("|pinned_sessions={}|",first.sessions))||
  !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|s|proof.contains(s)){
  return Err("NATIVE365_BOUNDARY_HOLD".into())}
 if before!=read(Path::new(&a[2]),8*1024*1024)?||
  checkpoint!=read(Path::new(&a[3]),2048)?{return Err("HISTORICAL_SOURCE_CHANGED_HOLD".into())}
 Ok(format!("SAPPHON366|1|assessment=TWO_SIGNED_HISTORICAL_FINALITY_RECEIPTS_HOLD|pinned_sessions={}|cryptographic_signers=2|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",first.sessions))
}
fn run(args:&[String])->Result<String,String>{match args.get(1).map(String::as_str){
 Some("compare")=>compare(args),Some("verify")=>verify(args),
 _=>Err("USAGE compare <claimA> <sigA> <pubA> <pinA> <claimB> <sigB> <pubB> <pinB> | verify <history365> <checkpoint365> <outside_sha256> <root> <enrollment> <witnessA> <witnessB> <rust365> <challenge> <min_sessions> <claimA> <sigA> <pubA> <pinA> <claimB> <sigB> <pubB> <pinB>".into())
}}
fn main(){let args:Vec<_>=env::args().collect();match run(&args){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn example()->String{format!("SAPPHON366FINALITY|1|signer={}|challenge={}|sessions=1|revocations=2|anchor365_sha256={}|root={}|enrollment_sha256={}|witness_a={}|witness_b={}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64),"f".repeat(64),"1".repeat(64))}
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn strict_claim(){assert!(parse(example().as_bytes()).is_ok());assert!(parse(example().replace("sessions=1","sessions=01").as_bytes()).is_err());assert!(parse(example().replace("decision=HOLD","decision=PASS").as_bytes()).is_err())}
 #[test]fn signed_equivocation(){let x=parse(example().as_bytes()).unwrap();let mut y=x.clone();y.signer="9".repeat(64);y.anchor="8".repeat(64);assert!(reconcile(&x,&y).is_err());}
}