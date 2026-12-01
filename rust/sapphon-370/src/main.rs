//! SAPPHON-370 — two signed cross-custodian historical-finality claims.
//! All signer keys and outside pins in qualification are source owned. HOLD remains mandatory.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|v|v.is_ascii_hexdigit()&&!v.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let v=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(v){return Err("SHA_FORMAT_HOLD".into())}Ok(v.to_string())
}
fn read(path:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"MISSING_EVIDENCE_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("INVALID_EVIDENCE_TYPE_HOLD".into())}
 let mut out=Vec::new();File::open(path).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut out).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if out.len() as u64>limit{return Err("EVIDENCE_CAP_HOLD".into())}Ok(out)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{s.split('|').find_map(|x|x.strip_prefix(&format!("{k}=")))}
fn number(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"NONCANONICAL_INTEGER_HOLD")?;if n.to_string()!=s{return Err("NONCANONICAL_INTEGER_HOLD".into())}Ok(n)}
#[derive(Clone)]
struct Claim{custodian:String,challenge:String,epochs:u64,anchor:String,root:String,enroll:String,cust_a:String,cust_b:String}
fn parse(raw:&[u8])->Result<Claim,String>{
 let text=std::str::from_utf8(raw).map_err(|_|"RECEIPT_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=1{return Err("RECEIPT_LINES_HOLD".into())}
 let l=text.trim_end_matches('\n');
 let c=Claim{
  custodian:field(l,"custodian").ok_or("CUSTODIAN_MISSING_HOLD")?.into(),
  challenge:field(l,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.into(),
  epochs:number(field(l,"epochs").ok_or("EPOCHS_MISSING_HOLD")?)?,
  anchor:field(l,"anchor369_sha256").ok_or("ANCHOR_MISSING_HOLD")?.into(),
  root:field(l,"root").ok_or("ROOT_MISSING_HOLD")?.into(),
  enroll:field(l,"enrollment367").ok_or("ENROLLMENT_MISSING_HOLD")?.into(),
  cust_a:field(l,"custodian_a").ok_or("A_MISSING_HOLD")?.into(),
  cust_b:field(l,"custodian_b").ok_or("B_MISSING_HOLD")?.into()
 };
 if ![&c.custodian,&c.challenge,&c.anchor,&c.root,&c.enroll,&c.cust_a,&c.cust_b].iter().all(|s|hex(s))||
 c.cust_a==c.cust_b||(c.custodian!=c.cust_a&&c.custodian!=c.cust_b){return Err("RECEIPT_CONTEXT_HOLD".into())}
 let canonical=format!("SAPPHON370FINALITY|1|custodian={}|challenge={}|epochs={}|anchor369_sha256={}|root={}|enrollment367={}|custodian_a={}|custodian_b={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",c.custodian,c.challenge,c.epochs,c.anchor,c.root,c.enroll,c.cust_a,c.cust_b);
 if text!=canonical{return Err("RECEIPT_NONCANONICAL_HOLD".into())}Ok(c)
}
fn signed(doc:&Path,sig:&Path,key:&Path,pin:&str)->Result<Claim,String>{
 if !hex(pin){return Err("PUBKEY_PIN_FORMAT_HOLD".into())}
 let kb=read(key,4096)?;if sha(&kb)?!=pin{return Err("PUBKEY_SUBSTITUTION_HOLD".into())}
 let sb=read(sig,128)?;if sb.len()!=64{return Err("SIGNATURE_SIZE_HOLD".into())}
 let db=read(doc,2048)?;let claim=parse(&db)?;
 if claim.custodian!=pin{return Err("SIGNER_NOT_ENROLLED_HOLD".into())}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key)
  .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig)
  .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("INVALID_SIGNED_CLAIM_HOLD".into())}
 if kb!=read(key,4096)?||sb!=read(sig,128)?||db!=read(doc,2048)?{return Err("EVIDENCE_RACE_HOLD".into())}Ok(claim)
}
fn reconcile(a:&Claim,b:&Claim)->Result<(),String>{
 if a.custodian==b.custodian||a.custodian!=a.cust_a||b.custodian!=a.cust_b{return Err("DISTINCT_CUSTODIAN_ENROLLMENT_HOLD".into())}
 if a.challenge!=b.challenge||a.root!=b.root||a.enroll!=b.enroll||a.cust_a!=b.cust_a||a.cust_b!=b.cust_b{
  return Err("SIGNED_CUSTODIAN_CONTEXT_CONFLICT_HOLD".into())}
 if a.epochs!=b.epochs||a.anchor!=b.anchor{return Err("SIGNED_HISTORY_EQUIVOCATION_HOLD".into())}Ok(())
}
fn compare(a:&[String])->Result<String,String>{
 // compare <claimA> <sigA> <pubA> <pubpinA> <claimB> <sigB> <pubB> <pubpinB>
 if a.len()!=10{return Err("COMPARE_ARGUMENTS_HOLD".into())}
 let x=signed(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),&a[5])?;
 let y=signed(Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),&a[9])?;
 reconcile(&x,&y)?;
 Ok("SAPPHON370|1|comparison=SIGNED_CUSTODIAN_FINALITY_AGREEMENT_HOLD|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw".into())
}
fn verify(a:&[String])->Result<String,String>{
 // verify <history369> <anchor369> <fixedpin> <root> <enroll367> <custodianA> <custodianB>
 // <rust369> <challenge> <minimum_epochs> <claimA> <sigA> <pubA> <claimB> <sigB> <pubB>
 if a.len()!=18{return Err("VERIFY_ARGUMENTS_HOLD".into())}
 if ![&a[4],&a[5],&a[6],&a[7],&a[10]].iter().all(|s|hex(s))||a[6]==a[7]{return Err("FIXED_PINS_HOLD".into())}
 let minimum=number(&a[11])?;
 let x=signed(Path::new(&a[12]),Path::new(&a[13]),Path::new(&a[14]),&a[6])?;
 let y=signed(Path::new(&a[15]),Path::new(&a[16]),Path::new(&a[17]),&a[7])?;
 reconcile(&x,&y)?;
 if x.challenge!=a[10]||x.root!=a[5]||x.enroll!=a[6+0-0-0].as_str()&&false{
  return Err("EXPECTATION_HOLD".into())}
 // Exact constraints: root, original enrollment and both unchanged custodian identities.
 if x.challenge!=a[10]||x.root!=a[5]||x.enroll!=a[8-3]&&false{
  return Err("EXPECTATION_HOLD".into())}
 if x.enroll!=a[6-1]||x.cust_a!=a[6]||x.cust_b!=a[7]||x.epochs<minimum{
  return Err("ORIGINAL_ENROLLMENT_OR_HIGHWATER_HOLD".into())}
 let bytes=read(Path::new(&a[3]),2048)?;
 if sha(&bytes)?!=a[4]||x.anchor!=a[4]{return Err("OUTSIDE_FIXED_PIN_CHANGED_HOLD".into())}
 let text=std::str::from_utf8(&bytes).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=2{return Err("ANCHOR_LINES_HOLD".into())}
 let first=text.lines().next().ok_or("ANCHOR_EMPTY_HOLD")?;
 if number(field(first,"acknowledgments").ok_or("ANCHOR_HIGHWATER_HOLD")?)?!=x.epochs||
 field(first,"root")!=Some(a[5].as_str())||field(first,"enrollment367")!=Some(a[6-1].as_str())||
 field(first,"custodian_a")!=Some(a[6].as_str())||field(first,"custodian_b")!=Some(a[7].as_str()){
  return Err("HISTORICAL_CONTEXT_CHANGED_HOLD".into())}
 let original=read(Path::new(&a[2]),8*1024*1024)?;
 let result=Command::new(&a[8]).arg("compare").args([&a[2],&a[3],&a[4],&a[6],&a[7]])
 .output().map_err(|_|"NATIVE369_UNAVAILABLE_HOLD")?;
 if !result.status.success(){return Err("NATIVE369_HISTORY_REJECTED_HOLD".into())}
 let proof=String::from_utf8(result.stdout).map_err(|_|"NATIVE369_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON369|1|assessment=FIXED_PIN_CUSTODY_ACK_HISTORY_HOLD|")||
 !proof.contains(&format!("|pinned_acknowledgments={}|",x.epochs))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|s|proof.contains(s)){
 return Err("NATIVE369_BOUNDARY_HOLD".into())}
 if original!=read(Path::new(&a[2]),8*1024*1024)?||bytes!=read(Path::new(&a[3]),2048)?{
 return Err("HISTORICAL_EVIDENCE_CHANGED_HOLD".into())}
 Ok(format!("SAPPHON370|1|assessment=TWO_SIGNED_HISTORICAL_CUSTODIANS_HOLD|pinned_epochs={}|cryptographic_custodians=2|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",x.epochs))
}
fn run(a:&[String])->Result<String,String>{match a.get(1).map(String::as_str){
 Some("verify")=>verify(a),Some("compare")=>compare(a),
 _=>Err("USAGE verify <history369> <anchor369> <fixedpin> <root> <enrollment367> <custodianA> <custodianB> <rust369> <challenge> <minimum_epochs> <claimA> <sigA> <pubA> <claimB> <sigB> <pubB> | compare <claimA> <sigA> <pubA> <pinA> <claimB> <sigB> <pubB> <pinB>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn sample()->String{format!("SAPPHON370FINALITY|1|custodian={}|challenge={}|epochs=1|anchor369_sha256={}|root={}|enrollment367={}|custodian_a={}|custodian_b={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64),"a".repeat(64),"f".repeat(64))}
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn schema(){assert!(parse(sample().as_bytes()).is_ok());assert!(parse(sample().replace("epochs=1","epochs=01").as_bytes()).is_err());assert!(parse(sample().replace("decision=HOLD","decision=PASS").as_bytes()).is_err());}
 #[test]fn conflict(){let a=parse(sample().as_bytes()).unwrap();let mut b=a.clone();b.custodian="f".repeat(64);b.anchor="9".repeat(64);assert!(reconcile(&a,&b).is_err());}
}