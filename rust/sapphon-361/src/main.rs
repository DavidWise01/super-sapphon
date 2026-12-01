//! SAPPHON-361: signed witness-highwater custody receipts over a fixed SAPPHON-360 prefix.
//! This is a local-file cryptographic fixture, NOT authenticated external custody.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(x:&str)->bool{x.len()==64&&x.bytes().all(|c|c.is_ascii_hexdigit()&&!c.is_ascii_uppercase())}
fn hash(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(h){return Err("SHA_FORMAT_HOLD".into())}Ok(h.into())
}
fn read(path:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"MISSING_EVIDENCE_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("EVIDENCE_TYPE_HOLD".into())}
 let mut b=Vec::new();
 File::open(path).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut b).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if b.len() as u64>limit{return Err("EVIDENCE_LIMIT_HOLD".into())}Ok(b)
}
fn field<'a>(l:&'a str,k:&str)->Option<&'a str>{l.split('|').find_map(|p|p.strip_prefix(&format!("{k}=")))}
fn number(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"NUMBER_INVALID_HOLD")?;if n.to_string()!=s{return Err("NONCANONICAL_NUMBER_HOLD".into())}Ok(n)}
#[derive(Clone)]
struct Receipt{custodian:String,challenge:String,sessions:u64,rotations:String,anchor:String,witness_a:String,witness_b:String}
fn parse(raw:&[u8])->Result<Receipt,String>{
 let t=std::str::from_utf8(raw).map_err(|_|"RECEIPT_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("RECEIPT_LINES_HOLD".into())}
 let l=t.trim_end_matches('\n');
 let custodian=field(l,"custodian").ok_or("CUSTODIAN_HOLD")?.to_string();
 let challenge=field(l,"challenge").ok_or("CHALLENGE_HOLD")?.to_string();
 let sessions=number(field(l,"sessions").ok_or("SESSIONS_HOLD")?)?;
 let rotations=field(l,"rotations").ok_or("ROTATIONS_HOLD")?.to_string();
 let anchor=field(l,"anchor_sha256").ok_or("ANCHOR_HOLD")?.to_string();
 let witness_a=field(l,"witness_a").ok_or("WITNESS_A_HOLD")?.to_string();
 let witness_b=field(l,"witness_b").ok_or("WITNESS_B_HOLD")?.to_string();
 if ![&custodian,&challenge,&anchor,&witness_a,&witness_b].iter().all(|s|hex(s))||
 witness_a==witness_b||(rotations!="NONE"&&number(&rotations).is_err())||
 (sessions==0&&rotations!="NONE")||(sessions>0&&rotations=="NONE"){
  return Err("RECEIPT_FIELDS_HOLD".into())}
 let canonical=format!("SAPPHON361CUSTODY|1|custodian={custodian}|challenge={challenge}|sessions={sessions}|rotations={rotations}|anchor_sha256={anchor}|witness_a={witness_a}|witness_b={witness_b}|custody=UNVERIFIED_FILE_FIXTURE|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if t!=canonical{return Err("RECEIPT_CANONICAL_HOLD".into())}
 Ok(Receipt{custodian,challenge,sessions,rotations,anchor,witness_a,witness_b})
}
fn signed(doc:&Path,sig:&Path,key:&Path,pin:&str)->Result<Receipt,String>{
 if !hex(pin){return Err("CUSTODIAN_PIN_FORMAT_HOLD".into())}
 let kb=read(key,4096)?;if hash(&kb)?!=pin{return Err("CUSTODIAN_KEY_REPLACED_HOLD".into())}
 let sb=read(sig,128)?;if sb.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into())}
 let db=read(doc,2048)?;let r=parse(&db)?;
 if r.custodian!=pin{return Err("CUSTODIAN_IDENTITY_HOLD".into())}
 let output=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key)
 .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig)
 .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("SIGNED_CUSTODY_INVALID_HOLD".into())}
 if kb!=read(key,4096)?||sb!=read(sig,128)?||db!=read(doc,2048)?{return Err("EVIDENCE_CHANGED_HOLD".into())}
 Ok(r)
}
fn reconcile(a:&Receipt,b:&Receipt,allow_same:bool)->Result<(),String>{
 if !allow_same&&a.custodian==b.custodian{return Err("DUPLICATE_CUSTODIAN_IDENTITY_HOLD".into())}
 if a.challenge!=b.challenge||a.witness_a!=b.witness_a||a.witness_b!=b.witness_b{
 return Err("INCOMPATIBLE_SIGNED_CONTEXT_HOLD".into())}
 if a.sessions!=b.sessions||a.rotations!=b.rotations||a.anchor!=b.anchor{
 return Err("SIGNED_CHECKPOINT_EQUIVOCATION_HOLD".into())}Ok(())
}
fn verify(a:&[String])->Result<String,String>{
 // verify <history360> <anchor360> <fixed_outside_pin64> <witness_a_pin64> <witness_b_pin64>
 // <rust360> <challenge64> <minimum_sessions> <receiptA> <signatureA> <pubA> <pinA>
 // <receiptB> <signatureB> <pubB> <pinB>
 if a.len()!=18{return Err("VERIFY_ARGUMENTS_HOLD".into())}
 let x=signed(Path::new(&a[10]),Path::new(&a[11]),Path::new(&a[12]),&a[13])?;
 let y=signed(Path::new(&a[14]),Path::new(&a[15]),Path::new(&a[16]),&a[17])?;
 reconcile(&x,&y,false)?;
 if !hex(&a[8])||x.challenge!=a[8]||x.witness_a!=a[5]||x.witness_b!=a[6]{
 return Err("EXPECTED_CUSTODY_CONTEXT_HOLD".into())}
 let minimum=number(&a[9])?;
 if x.sessions<minimum{return Err("STALE_CUSTODIAN_HIGHWATER_HOLD".into())}
 let anchor=read(Path::new(&a[3]),2048)?;
 if !hex(&a[4])||hash(&anchor)?!=a[4]||x.anchor!=a[4]{return Err("FIXED_OUTSIDE_PIN_MISMATCH_HOLD".into())}
 let t=std::str::from_utf8(&anchor).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("ANCHOR_LINES_HOLD".into())}
 let first=t.lines().next().ok_or("ANCHOR_EMPTY_HOLD")?;
 let n=number(field(first,"sessions").ok_or("ANCHOR_SESSION_HOLD")?)?;
 let rotations=field(first,"rotations").ok_or("ANCHOR_ROTATIONS_HOLD")?;
 if n!=x.sessions||rotations!=x.rotations||
 field(first,"witness_a")!=Some(a[5].as_str())||field(first,"witness_b")!=Some(a[6].as_str()){
 return Err("SIGNED_ANCHOR_CONTEXT_HOLD".into())}
 let out=Command::new(&a[7]).arg("compare").args([&a[2],&a[3],&a[4],&a[5],&a[6]])
 .output().map_err(|_|"NATIVE360_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE360_REJECTED_HOLD".into())}
 let proof=String::from_utf8(out.stdout).map_err(|_|"NATIVE360_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON360|1|comparison=FIXED_PIN_WITNESS_HISTORY_HOLD|")||
 !proof.contains(&format!("|pinned_sessions={n}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|v|proof.contains(v)){
 return Err("NATIVE360_BOUNDARY_HOLD".into())}
 if anchor!=read(Path::new(&a[3]),2048)?{return Err("ANCHOR_CHANGED_HOLD".into())}
 Ok(format!("SAPPHON361|1|assessment=TWO_SIGNED_CUSTODY_RECEIPTS_MATCH_HOLD|pinned_sessions={n}|cryptographic_signers=2|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn compare(a:&[String])->Result<String,String>{
 // compare <receiptA> <signatureA> <pubA> <pinA> <receiptB> <signatureB> <pubB> <pinB>
 if a.len()!=10{return Err("COMPARE_ARGUMENTS_HOLD".into())}
 let x=signed(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),&a[5])?;
 let y=signed(Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),&a[9])?;
 reconcile(&x,&y,false)?;
 Ok("SAPPHON361|1|comparison=SIGNED_CUSTODY_CHECKPOINTS_MATCH_HOLD|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw".into())
}
fn run(a:&[String])->Result<String,String>{match a.get(1).map(String::as_str){
 Some("verify")=>verify(a),Some("compare")=>compare(a),
 _=>Err("USAGE verify <history360> <anchor360> <outside_pin64> <witness_a_pin64> <witness_b_pin64> <rust360> <challenge64> <min_sessions> <receiptA> <sigA> <pubA> <pinA> <receiptB> <sigB> <pubB> <pinB> | compare <receiptA> <sigA> <pubA> <pinA> <receiptB> <sigB> <pubB> <pinB>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn sample()->String{format!("SAPPHON361CUSTODY|1|custodian={}|challenge={}|sessions=1|rotations=2|anchor_sha256={}|witness_a={}|witness_b={}|custody=UNVERIFIED_FILE_FIXTURE|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64))}
 #[test]fn sha_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn exact_schema(){assert!(parse(sample().as_bytes()).is_ok());assert!(parse(sample().replace("sessions=1","sessions=01").as_bytes()).is_err());assert!(parse(sample().replace("decision=HOLD","decision=PASS").as_bytes()).is_err())}
 #[test]fn signed_conflicts(){let x=parse(sample().as_bytes()).unwrap();let mut y=x.clone();y.anchor="f".repeat(64);assert!(reconcile(&x,&y,true).is_err())}
}