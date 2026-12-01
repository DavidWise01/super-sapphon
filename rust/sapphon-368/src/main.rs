//! SAPPHON-368 — root-signed custody enrollment + two signed checkpoint acknowledgements.
//! Files are local fixture retrieval, NOT independently retained external evidence.
//! Successful cryptographic comparison is HOLD, never authority to admit or recover.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(data:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(data).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let stdout=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let value=stdout.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(value){return Err("SHA_FORMAT_HOLD".into())}Ok(value.to_owned())
}
fn read(path:&Path,limit:u64)->Result<Vec<u8>,String>{
 let meta=fs::symlink_metadata(path).map_err(|_|"CUSTODY_EVIDENCE_UNAVAILABLE_HOLD")?;
 if !meta.is_file()||meta.file_type().is_symlink()||meta.len()>limit{return Err("CUSTODY_EVIDENCE_TYPE_HOLD".into())}
 let mut out=Vec::new();
 File::open(path).map_err(|_|"CUSTODY_OPEN_HOLD")?.take(limit+1).read_to_end(&mut out).map_err(|_|"CUSTODY_READ_HOLD")?;
 if out.len() as u64>limit{return Err("CUSTODY_SIZE_HOLD".into())}Ok(out)
}
fn field<'a>(line:&'a str,key:&str)->Option<&'a str>{line.split('|').find_map(|p|p.strip_prefix(&format!("{key}=")))}
fn integer(s:&str)->Result<u64,String>{
 let n=s.parse::<u64>().map_err(|_|"NONCANONICAL_NUMBER_HOLD")?;
 if n.to_string()!=s{return Err("NONCANONICAL_NUMBER_HOLD".into())}Ok(n)
}
fn signed(doc:&Path,sig:&Path,pubkey:&Path,pin:&str)->Result<Vec<u8>,String>{
 if !hex(pin){return Err("SIGNING_PIN_FORMAT_HOLD".into())}
 let key=read(pubkey,4096)?;
 if sha(&key)?!=pin{return Err("SUBSTITUTED_CUSTODY_KEY_HOLD".into())}
 let signature=read(sig,128)?;
 if signature.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into())}
 let document=read(doc,4096)?;
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(pubkey)
 .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig)
 .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("INVALID_CUSTODY_SIGNATURE_HOLD".into())}
 if key!=read(pubkey,4096)?||signature!=read(sig,128)?||document!=read(doc,4096)?{
 return Err("CUSTODY_EVIDENCE_RACE_HOLD".into())}
 Ok(document)
}
struct Enroll{root:String,ancestry:String,signer_a:String,signer_b:String,cust_a:String,cust_b:String,challenge:String,checkpoint:String,minimum:u64}
fn enroll(raw:&[u8])->Result<Enroll,String>{
 let t=std::str::from_utf8(raw).map_err(|_|"ENROLL_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("ENROLL_LINES_HOLD".into())}
 let l=t.trim_end_matches('\n');
 let r=Enroll{
  root:field(l,"root").ok_or("ROOT_MISSING_HOLD")?.into(),
  ancestry:field(l,"enrollment367").ok_or("ANCESTRY_MISSING_HOLD")?.into(),
  signer_a:field(l,"signer_a").ok_or("SIGNER_A_MISSING_HOLD")?.into(),
  signer_b:field(l,"signer_b").ok_or("SIGNER_B_MISSING_HOLD")?.into(),
  cust_a:field(l,"custodian_a").ok_or("CUSTODIAN_A_MISSING_HOLD")?.into(),
  cust_b:field(l,"custodian_b").ok_or("CUSTODIAN_B_MISSING_HOLD")?.into(),
  challenge:field(l,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.into(),
  checkpoint:field(l,"checkpoint367_sha256").ok_or("CHECKPOINT_MISSING_HOLD")?.into(),
  minimum:integer(field(l,"minimum_records").ok_or("MINIMUM_MISSING_HOLD")?)?,
 };
 if ![&r.root,&r.ancestry,&r.signer_a,&r.signer_b,&r.cust_a,&r.cust_b,&r.challenge,&r.checkpoint].iter().all(|v|hex(v))||
 r.cust_a==r.cust_b||r.signer_a==r.signer_b{return Err("ENROLL_FIELDS_HOLD".into())}
 let canonical=format!("SAPPHON368ENROLL|1|root={}|enrollment367={}|signer_a={}|signer_b={}|custodian_a={}|custodian_b={}|challenge={}|checkpoint367_sha256={}|minimum_records={}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",r.root,r.ancestry,r.signer_a,r.signer_b,r.cust_a,r.cust_b,r.challenge,r.checkpoint,r.minimum);
 if canonical!=t{return Err("ENROLL_CANONICAL_HOLD".into())}Ok(r)
}
struct Ack{custodian:String,challenge:String,records:u64,checkpoint:String,enrollment:String,root:String}
fn ack(raw:&[u8])->Result<Ack,String>{
 let t=std::str::from_utf8(raw).map_err(|_|"ACK_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("ACK_LINES_HOLD".into())}
 let l=t.trim_end_matches('\n');
 let r=Ack{
  custodian:field(l,"custodian").ok_or("ACK_CUSTODIAN_HOLD")?.into(),
  challenge:field(l,"challenge").ok_or("ACK_CHALLENGE_HOLD")?.into(),
  records:integer(field(l,"records").ok_or("ACK_RECORDS_HOLD")?)?,
  checkpoint:field(l,"checkpoint367_sha256").ok_or("ACK_CHECKPOINT_HOLD")?.into(),
  enrollment:field(l,"enrollment368_sha256").ok_or("ACK_ENROLLMENT_HOLD")?.into(),
  root:field(l,"root").ok_or("ACK_ROOT_HOLD")?.into(),
 };
 if ![&r.custodian,&r.challenge,&r.checkpoint,&r.enrollment,&r.root].iter().all(|v|hex(v)){return Err("ACK_FIELDS_HOLD".into())}
 let canonical=format!("SAPPHON368CUSTODY|1|custodian={}|challenge={}|records={}|checkpoint367_sha256={}|enrollment368_sha256={}|root={}|channel=LOCAL_FILE_FIXTURE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",r.custodian,r.challenge,r.records,r.checkpoint,r.enrollment,r.root);
 if t!=canonical{return Err("ACK_CANONICAL_HOLD".into())}Ok(r)
}
fn run(a:&[String])->Result<String,String>{
 // verify <history367> <checkpoint367> <outside_pin> <root> <enrollment367> <signer_a>
 // <signer_b> <native367> <challenge> <minimum_records> <enroll_doc> <enroll_sig>
 // <enroll_authority_pub> <enroll_authority_pin> <frozen_enroll_sha256>
 // <ack_a> <sig_a> <pub_a> <pin_a> <ack_b> <sig_b> <pub_b> <pin_b>
 if a.get(1).map(String::as_str)!=Some("verify")||a.len()!=25{return Err("USAGE verify <history367> <checkpoint367> <outside_pin> <root> <enrollment367> <signerA> <signerB> <native367> <challenge> <min_records> <enroll_doc> <enroll_sig> <enroll_pub> <enroll_pub_pin> <frozen_enroll_sha256> <ackA> <sigA> <pubA> <pinA> <ackB> <sigB> <pubB> <pinB>".into())}
 if ![&a[4],&a[5],&a[6],&a[7],&a[10],&a[15],&a[16],&a[20],&a[24]].iter().all(|s|hex(s))||
 a[20]==a[24]||a[6]==a[7]{return Err("EXPECTED_PINS_INVALID_HOLD".into())}
 let minimum=integer(&a[11])?;
 let enraw=signed(Path::new(&a[12]),Path::new(&a[13]),Path::new(&a[14]),&a[15])?;
 if sha(&enraw)?!=a[16]{return Err("FROZEN_ENROLLMENT_REPLACED_HOLD".into())}
 let en=enroll(&enraw)?;
 if en.root!=a[5]||en.ancestry!=a[6]||en.signer_a!=a[7]||en.signer_b!=a[8]||
 en.challenge!=a[10]||en.checkpoint!=a[4]||en.minimum!=minimum||
 en.cust_a!=a[20]||en.cust_b!=a[24]{return Err("ROOT_SIGNED_ENROLLMENT_CONTEXT_HOLD".into())}
 let xraw=signed(Path::new(&a[17]),Path::new(&a[18]),Path::new(&a[19]),&a[20])?;
 let yraw=signed(Path::new(&a[21]),Path::new(&a[22]),Path::new(&a[23]),&a[24])?;
 let x=ack(&xraw)?;let y=ack(&yraw)?;
 if x.custodian!=en.cust_a||y.custodian!=en.cust_b||
 x.challenge!=en.challenge||y.challenge!=en.challenge||
 x.records!=y.records||x.records<minimum||
 x.checkpoint!=en.checkpoint||y.checkpoint!=en.checkpoint||
 x.enrollment!=a[16]||y.enrollment!=a[16]||
 x.root!=en.root||y.root!=en.root{return Err("CUSTODY_EQUIVOCATION_OR_STALE_HOLD".into())}
 let checkpoint=read(Path::new(&a[3]),2048)?;
 if sha(&checkpoint)?!=a[4]{return Err("ORIGINAL_OUTSIDE_CHECKPOINT_CHANGED_HOLD".into())}
 let t=std::str::from_utf8(&checkpoint).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("ANCHOR_LINES_HOLD".into())}
 let l=t.lines().next().ok_or("ANCHOR_EMPTY_HOLD")?;
 if integer(field(l,"records").ok_or("ANCHOR_RECORDS_HOLD")?)?!=x.records||
 field(l,"root")!=Some(en.root.as_str())||
 field(l,"enrollment_sha256")!=Some(en.ancestry.as_str())||
 field(l,"signer_a")!=Some(en.signer_a.as_str())||
 field(l,"signer_b")!=Some(en.signer_b.as_str()){return Err("ANCESTRY_NOT_BOUND_HOLD".into())}
 let old_history=read(Path::new(&a[2]),8*1024*1024)?;
 let result=Command::new(&a[9]).arg("compare").args([&a[2],&a[3],&a[4],&a[7],&a[8]])
 .output().map_err(|_|"NATIVE367_UNAVAILABLE_HOLD")?;
 if !result.status.success(){return Err("NATIVE367_CHECKPOINT_REJECTED_HOLD".into())}
 let proof=String::from_utf8(result.stdout).map_err(|_|"NATIVE367_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON367|1|assessment=FIXED_PIN_FINALITY_PREFIX_HOLD|")||
 !proof.contains(&format!("|pinned_records={}|",x.records))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|v|proof.contains(v)){return Err("NATIVE367_BOUNDARY_HOLD".into())}
 if checkpoint!=read(Path::new(&a[3]),2048)?||enraw!=read(Path::new(&a[12]),4096)?||
 xraw!=read(Path::new(&a[17]),4096)?||yraw!=read(Path::new(&a[21]),4096)?||
 old_history!=read(Path::new(&a[2]),8*1024*1024)?{return Err("EVIDENCE_RACE_HOLD".into())}
 Ok(format!("SAPPHON368|1|assessment=ROOT_ENROLLED_TWO_SIGNED_CUSTODY_ACKS_HOLD|pinned_records={}|cryptographic_custodians=2|retrieval=LOCAL_FILE_ONLY|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",x.records))
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(x)=>println!("{x}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn noncanonical_number(){assert_eq!(integer("11").unwrap(),11);assert!(integer("011").is_err());}
 #[test]fn signed_ack_schema(){let t=format!("SAPPHON368CUSTODY|1|custodian={}|challenge={}|records=1|checkpoint367_sha256={}|enrollment368_sha256={}|root={}|channel=LOCAL_FILE_FIXTURE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64));assert!(ack(t.as_bytes()).is_ok());assert!(ack(t.replace("decision=HOLD","decision=PASS").as_bytes()).is_err());}
}