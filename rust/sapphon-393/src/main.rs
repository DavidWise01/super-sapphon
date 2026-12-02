//! SAPPHON-393: cross-epoch signed custodian commitment confrontation.
//! All observed custodians and fixed original pins in CI remain source-owned.
//! Signed agreement is NOT independent custody or recovery authority.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn is_hex(x:&str)->bool{x.len()==64&&x.bytes().all(|c|c.is_ascii_hexdigit()&&!c.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !is_hex(h){return Err("SHA_FORMAT_HOLD".into())}Ok(h.to_string())
}
fn read(p:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"CUSTODIAN_ASSET_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err("CUSTODIAN_ASSET_TYPE_HOLD".into())}
 let mut b=Vec::new();File::open(p).map_err(|_|"CUSTODIAN_OPEN_HOLD")?.take(max+1).read_to_end(&mut b).map_err(|_|"CUSTODIAN_READ_HOLD")?;
 if b.len() as u64>max{return Err("CUSTODIAN_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(s:&'a str,key:&str)->Option<&'a str>{s.split('|').find_map(|x|x.strip_prefix(&format!("{key}=")))}
fn count(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"NONCANONICAL_COUNT_HOLD")?;if n==0||n>8192||n.to_string()!=s{return Err("NONCANONICAL_COUNT_HOLD".into())}Ok(n)}
#[derive(Clone,PartialEq,Eq)]
struct Claim{custodian:String,nonce:String,pin389prior:String,pin389next:String,pin391prior:String,pin391next:String,root:String,enrollment:String,p:u64,q:u64}
fn parse(data:&[u8])->Result<Claim,String>{
 let t=std::str::from_utf8(data).map_err(|_|"CLAIM_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("CLAIM_LINES_HOLD".into())}
 let l=t.trim_end_matches('\n');
 let c=Claim{
 custodian:field(l,"custodian").ok_or("CLAIM_CUSTODIAN_HOLD")?.into(),
 nonce:field(l,"challenge").ok_or("CLAIM_NONCE_HOLD")?.into(),
 pin389prior:field(l,"prior_pin389").ok_or("PRIOR_HISTORY_PIN_HOLD")?.into(),
 pin389next:field(l,"successor_pin389").ok_or("SUCCESSOR_HISTORY_PIN_HOLD")?.into(),
 pin391prior:field(l,"prior_pin391").ok_or("PRIOR_ARCHIVE_PIN_HOLD")?.into(),
 pin391next:field(l,"successor_pin391").ok_or("SUCCESSOR_ARCHIVE_PIN_HOLD")?.into(),
 root:field(l,"root").ok_or("ROOT_HOLD")?.into(),
 enrollment:field(l,"enrollment367").ok_or("ENROLLMENT_HOLD")?.into(),
 p:count(field(l,"prior_challenges").ok_or("PRIOR_COUNT_HOLD")?)?,
 q:count(field(l,"successor_challenges").ok_or("SUCCESSOR_COUNT_HOLD")?)?
 };
 if ![&c.custodian,&c.nonce,&c.pin389prior,&c.pin389next,&c.pin391prior,&c.pin391next,&c.root,&c.enrollment].iter().all(|v|is_hex(v))||
 c.q<=c.p{return Err("CLAIM_FORMAT_HOLD".into())}
 let expected=format!("SAPPHON393CUSTODY|1|custodian={}|challenge={}|prior_pin389={}|successor_pin389={}|prior_pin391={}|successor_pin391={}|root={}|enrollment367={}|prior_challenges={}|successor_challenges={}|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",c.custodian,c.nonce,c.pin389prior,c.pin389next,c.pin391prior,c.pin391next,c.root,c.enrollment,c.p,c.q);
 if expected!=t{return Err("CLAIM_NOT_CANONICAL_HOLD".into())}Ok(c)
}
fn signed(doc:&Path,sig:&Path,key:&Path,identity:&str)->Result<Claim,String>{
 if !is_hex(identity){return Err("IDENTITY_PIN_FORMAT_HOLD".into())}
 let pubkey=read(key,4096)?;
 if sha(&pubkey)?!=identity{return Err("CUSTODIAN_KEY_SUBSTITUTION_HOLD".into())}
 let original_sig=read(sig,128)?;if original_sig.len()!=64{return Err("CUSTODIAN_SIGNATURE_SIZE_HOLD".into())}
 let original_doc=read(doc,2048)?;let claim=parse(&original_doc)?;
 if claim.custodian!=identity{return Err("CUSTODIAN_UNENROLLED_HOLD".into())}
 let result=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key).arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !result.status.success(){return Err("CUSTODIAN_SIGNATURE_REJECTED_HOLD".into())}
 if pubkey!=read(key,4096)?||original_sig!=read(sig,128)?||original_doc!=read(doc,2048)?{return Err("CUSTODIAN_ASSET_CHANGED_HOLD".into())}
 Ok(claim)
}
fn run(a:&[String])->Result<String,String>{
 // verify <ALL 21 arguments from SAPPHON392 verify> <fresh challenge> <A claim> <A sig> <A pub> <B claim> <B sig> <B pub>
 if a.get(1).map(String::as_str)!=Some("verify")||a.len()!=31{return Err("USAGE verify <392-verify-arguments> <fresh_nonce> <claimA> <sigA> <pubA> <claimB> <sigB> <pubB>".into())}
 if ![&a[4],&a[7],&a[8],&a[9],&a[10],&a[11],&a[19],&a[23],&a[24]].iter().all(|v|is_hex(v))||a[10]==a[11]{return Err("FROZEN_EXPECTATIONS_HOLD".into())}
 let p=count(&a[17])?;let q=count(&a[21])?;
 if q<=p{return Err("CROSS_EPOCH_ORDER_HOLD".into())}
 let ca=signed(Path::new(&a[25]),Path::new(&a[26]),Path::new(&a[27]),&a[10])?;
 let cb=signed(Path::new(&a[28]),Path::new(&a[29]),Path::new(&a[30]),&a[11])?;
 if ca.custodian==cb.custodian{return Err("DUPLICATED_CUSTODIAN_HOLD".into())}
 let mut left=ca.clone();let mut right=cb.clone();left.custodian.clear();right.custodian.clear();
 if left!=right{return Err("CROSS_EPOCH_SIGNED_EQUIVOCATION_HOLD".into())}
 if ca.nonce!=a[24]||ca.pin389prior!=a[4]||ca.pin389next!=a[7]||
 ca.pin391prior!=a[19]||ca.pin391next!=a[23]||
 ca.root!=a[8]||ca.enrollment!=a[9]||ca.p!=p||ca.q!=q{
 return Err("SIGNED_ORIGINAL_COMMITMENT_CONTEXT_MISMATCH_HOLD".into())}
 let snapshot_paths=[2usize,3,5,6,18,22,25,26,27,28,29,30];
 let mut snapshots=Vec::new();
 for idx in snapshot_paths{snapshots.push((idx,read(Path::new(&a[idx]),8*1024*1024)?));}
 let output=Command::new(&a[12]).arg("verify").args(a[2..=11].iter()).args(a[13..=23].iter()).output().map_err(|_|"NATIVE392_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("NATIVE392_RECONCILIATION_REJECTED_HOLD".into())}
 let proof=String::from_utf8(output.stdout).map_err(|_|"NATIVE392_UTF8_HOLD")?;
 if proof.lines().count()!=1||
 !proof.starts_with("SAPPHON392|1|assessment=FROZEN_CROSS_SESSION_ARCHIVE_SUCCESSION_RECONCILED_HOLD|")||
 !proof.contains(&format!("|prior_challenges={p}|successor_challenges={q}|"))||
 !proof.contains(&format!("|historical_signatures_reverified={}|",(p+q)*2))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|v|proof.contains(v)){
  return Err("NATIVE392_CONSTITUTION_HOLD".into())}
 for(idx,old) in snapshots{if old!=read(Path::new(&a[idx]),8*1024*1024)?{return Err("SOURCE_RACE_HOLD".into())}}
 Ok(format!("SAPPHON393|1|assessment=TWO_SIGNED_FROZEN_ARCHIVE_SUCCESSION_COMMITMENTS_HOLD|prior_challenges={p}|successor_challenges={q}|authenticated_signers=2|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn main(){let args:Vec<_>=env::args().collect();match run(&args){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn known_sha(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn no_noncanonical_challenge(){let raw=format!("SAPPHON393CUSTODY|1|custodian={}|challenge={}|prior_pin389={}|successor_pin389={}|prior_pin391={}|successor_pin391={}|root={}|enrollment367={}|prior_challenges=1|successor_challenges=2|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64),"f".repeat(64),"1".repeat(64),"2".repeat(64));assert!(parse(raw.as_bytes()).is_ok());assert!(parse(raw.replace("decision=HOLD","decision=PASS").as_bytes()).is_err());}
}