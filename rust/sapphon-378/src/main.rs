//! SAPPHON-378 — signed commitment assertions, source-owned custody HOLD.
//! The verifier refuses to infer external independence from two local Ed25519 keys.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(bytes).map_err(|_|"SHA_STDIN_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let v=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(v){return Err("SHA_FORMAT_HOLD".into())}Ok(v.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"HISTORICAL_ASSET_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("HISTORICAL_ASSET_TYPE_HOLD".into())}
 let mut v=Vec::new();File::open(p).map_err(|_|"HISTORICAL_ASSET_OPEN_HOLD")?.take(cap+1).read_to_end(&mut v).map_err(|_|"HISTORICAL_ASSET_READ_HOLD")?;
 if v.len() as u64>cap{return Err("HISTORICAL_ASSET_CAP_HOLD".into())}Ok(v)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{s.split('|').find_map(|p|p.strip_prefix(&format!("{k}=")))}
fn number(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"COUNT_INVALID_HOLD")?;if n==0||n.to_string()!=s{return Err("COUNT_NONCANONICAL_HOLD".into())}Ok(n)}
#[derive(Clone)]
struct Claim{signer:String,nonce:String,ledger:String,archive:String,root:String,enroll:String,records:u64}
fn parse(bytes:&[u8])->Result<Claim,String>{
 let s=std::str::from_utf8(bytes).map_err(|_|"CLAIM_UTF8_HOLD")?;
 if !s.ends_with('\n')||s.lines().count()!=1{return Err("CLAIM_LINES_HOLD".into())}
 let line=s.trim_end_matches('\n');
 let c=Claim{signer:field(line,"custodian").ok_or("CLAIM_CUSTODIAN_HOLD")?.into(),
 nonce:field(line,"challenge").ok_or("CLAIM_NONCE_HOLD")?.into(),
 ledger:field(line,"pin375").ok_or("CLAIM_LEDGER_HOLD")?.into(),
 archive:field(line,"pin377").ok_or("CLAIM_ARCHIVE_HOLD")?.into(),
 root:field(line,"root").ok_or("CLAIM_ROOT_HOLD")?.into(),
 enroll:field(line,"enrollment367").ok_or("CLAIM_ENROLLMENT_HOLD")?.into(),
 records:number(field(line,"records").ok_or("CLAIM_RECORDS_HOLD")?)?};
 if ![&c.signer,&c.nonce,&c.ledger,&c.archive,&c.root,&c.enroll].iter().all(|x|hex(x)){return Err("CLAIM_NONCANONICAL_HEX_HOLD".into())}
 let canonical=format!("SAPPHON378CUSTODY|1|custodian={}|challenge={}|pin375={}|pin377={}|root={}|enrollment367={}|records={}|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",c.signer,c.nonce,c.ledger,c.archive,c.root,c.enroll,c.records);
 if canonical!=s{return Err("CLAIM_CANONICAL_HOLD".into())}Ok(c)
}
fn signed(doc:&Path,sig:&Path,pubkey:&Path,pin:&str)->Result<Claim,String>{
 if !hex(pin){return Err("KEY_PIN_FORMAT_HOLD".into())}
 let key=read(pubkey,4096)?;if sha(&key)?!=pin{return Err("CUSTODIAN_KEY_SUBSTITUTED_HOLD".into())}
 let sign=read(sig,128)?;if sign.len()!=64{return Err("ED25519_LENGTH_HOLD".into())}
 let data=read(doc,2048)?;let c=parse(&data)?;
 if c.signer!=pin{return Err("CUSTODIAN_NOT_ENROLLED_HOLD".into())}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(pubkey)
 .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("SIGNATURE_INVALID_HOLD".into())}
 if key!=read(pubkey,4096)?||sign!=read(sig,128)?||data!=read(doc,2048)?{return Err("CUSTODY_SIGNATURE_RACE_HOLD".into())}Ok(c)
}
fn run(a:&[String])->Result<String,String>{
 // verify <ledger375> <anchor375> <pin375> <root> <enroll367> <custA> <custB>
 // <rust377> <rust376> <rust375> <archive> <records> <manifest377> <pin377>
 // <fresh_nonce> <claimA> <sigA> <pubA> <claimB> <sigB> <pubB>
 if a.get(1).map(String::as_str)!=Some("verify")||a.len()!=23{return Err("USAGE verify <ledger375> <anchor375> <pin375> <root> <enroll367> <custA> <custB> <rust377> <rust376> <rust375> <archive> <records> <manifest377> <pin377> <challenge> <claimA> <sigA> <pubA> <claimB> <sigB> <pubB>".into())}
 if ![&a[4],&a[5],&a[6],&a[7],&a[8],&a[15],&a[16]].iter().all(|s|hex(s))||a[7]==a[8]{return Err("EXPECTED_PINS_HOLD".into())}
 let n=number(&a[13])?;
 let x=signed(Path::new(&a[17]),Path::new(&a[18]),Path::new(&a[19]),&a[7])?;
 let y=signed(Path::new(&a[20]),Path::new(&a[21]),Path::new(&a[22]),&a[8])?;
 if x.signer==y.signer||x.nonce!=y.nonce||x.ledger!=y.ledger||x.archive!=y.archive||x.root!=y.root||x.enroll!=y.enroll||x.records!=y.records{return Err("SIGNED_CUSTODY_DISAGREEMENT_HOLD".into())}
 if x.nonce!=a[16]||x.ledger!=a[4]||x.archive!=a[15]||x.root!=a[5]||x.enroll!=a[6]||x.records!=n{return Err("ORIGINAL_HISTORY_OR_CHALLENGE_HOLD".into())}
 let frozen=read(Path::new(&a[14]),8*1024*1024)?;
 if sha(&frozen)?!=a[15]{return Err("FROZEN_ARCHIVE_COMMITMENT_CHANGED_HOLD".into())}
 let original_ledger=read(Path::new(&a[2]),8*1024*1024)?;
 let original_anchor=read(Path::new(&a[3]),2048)?;
 let o=Command::new(&a[9]).arg("verify").args([&a[2],&a[3],&a[4],&a[5],&a[6],&a[7],&a[8],&a[10],&a[11],&a[12],&a[13],&a[14],&a[15]])
  .output().map_err(|_|"NATIVE377_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("ORIGINAL_FROZEN_ARCHIVE_FAILED_HOLD".into())}
 let proof=String::from_utf8(o.stdout).map_err(|_|"NATIVE377_OUTPUT_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON377|1|assessment=FROZEN_HISTORICAL_NONCE_EVIDENCE_HOLD|")||
 !proof.contains(&format!("|challenges={n}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|v|proof.contains(v)){return Err("NATIVE377_BOUNDARY_HOLD".into())}
 if frozen!=read(Path::new(&a[14]),8*1024*1024)?||original_ledger!=read(Path::new(&a[2]),8*1024*1024)?||original_anchor!=read(Path::new(&a[3]),2048)?{return Err("HISTORICAL_EVIDENCE_RACE_HOLD".into())}
 Ok(format!("SAPPHON378|1|assessment=SIGNED_PROTECTED_COMMITMENT_CHALLENGE_HOLD|records={n}|cryptographic_custodians=2|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn canonical_receipt(){let x=format!("SAPPHON378CUSTODY|1|custodian={}|challenge={}|pin375={}|pin377={}|root={}|enrollment367={}|records=2|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64),"f".repeat(64));assert!(parse(x.as_bytes()).is_ok());assert!(parse(x.replace("decision=HOLD","decision=PASS").as_bytes()).is_err());}
}