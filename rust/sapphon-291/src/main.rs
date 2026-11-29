//! SAPPHON-291 signed custody-receipt evidence, source-owned only.
//! Read-only verifier. Private keys are held by the external signer, never this binary.
//! Valid detached signature is NOT independently authenticated custodianship.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex64(x:&str)->bool{x.len()==64&&x.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn id(x:&str)->bool{!x.is_empty()&&x.len()<=40&&x.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA256_UNAVAILABLE")?;
 p.stdin.take().ok_or("SHA256_STDIN")?.write_all(b).map_err(|_|"SHA256_WRITE")?;
 let out=p.wait_with_output().map_err(|_|"SHA256_WAIT")?;
 if !out.status.success(){return Err("SHA256_FAILURE".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"SHA256_UTF8")?;
 let h=s.split_whitespace().next().ok_or("SHA256_EMPTY")?;
 if !hex64(h){return Err("SHA256_FORMAT".into());}Ok(h.into())
}
fn bytes(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_OR_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(b)
}
fn txt(path:&Path,cap:u64)->Result<String,String>{
 let b=bytes(path,cap)?;
 let s=String::from_utf8(b).map_err(|_|"FILE_UTF8_HOLD")?;
 if !s.ends_with('\n'){return Err("FILE_TRUNCATED_HOLD".into());}Ok(s)
}
#[derive(Clone,Debug)]
struct Anchor{who:String,rows:usize,nonce:String,head:String,digest:String}
fn anchor(path:&Path)->Result<Anchor,String>{
 let s=txt(path,2048)?;
 let lines:Vec<_>=s.lines().collect();
 if lines.len()!=2{return Err("ANCHOR_LINES_HOLD".into());}
 let f:Vec<_>=lines[0].split('|').collect();
 if f.len()!=10||f[0]!="SAPPHON290"||f[1]!="1"||f[6]!="custody=SOURCE_OWNED"||f[7]!="independent_authentication=UNVERIFIED"||f[8]!="decision=HOLD"||f[9]!="watermark=.dlw"{return Err("ANCHOR_SCHEMA_HOLD".into());}
 let who=f[2].strip_prefix("witness=").ok_or("ANCHOR_WITNESS_HOLD")?;
 let rows=f[3].strip_prefix("rows=").ok_or("ANCHOR_ROWS_HOLD")?.parse::<usize>().map_err(|_|"ANCHOR_ROWS_HOLD")?;
 let nonce=f[4].strip_prefix("highwater=").ok_or("ANCHOR_NONCE_HOLD")?;
 let head=f[5].strip_prefix("head=").ok_or("ANCHOR_HEAD_HOLD")?;
 if !id(who)||rows==0||rows>128||!hex64(nonce)||!hex64(head){return Err("ANCHOR_FIELDS_HOLD".into());}
 let digest=lines[1].strip_prefix("ANCHOR_SHA256|").ok_or("ANCHOR_DIGEST_HOLD")?;
 if !hex64(digest)||sha(format!("{}\n",lines[0]).as_bytes())?!=digest{return Err("ANCHOR_HASH_MISMATCH_HOLD".into());}
 Ok(Anchor{who:who.into(),rows,nonce:nonce.into(),head:head.into(),digest:digest.into()})
}
fn receipt(a:&Anchor,custodian:&str,challenge:&str)->Result<String,String>{
 if !id(custodian)||!hex64(challenge){return Err("RECEIPT_ARGUMENT_HOLD".into());}
 Ok(format!("SAPPHON291|1|custodian={custodian}|challenge={challenge}|witness={}|anchor_sha256={}|anchor_head={}|anchor_rows={}|anchor_nonce={}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|decision=HOLD|watermark=.dlw\n",a.who,a.digest,a.head,a.rows,a.nonce))
}
#[derive(Clone)]
struct Claim{a:Anchor,who:String,challenge:String,signature_digest:String}
fn verify(r:&Path,s:&Path,key:&Path,anchor_path:&Path,custodian:&str,challenge:&str)->Result<Claim,String>{
 let a=anchor(anchor_path)?;
 let expected=receipt(&a,custodian,challenge)?;
 let actual=bytes(r,2048)?;
 if actual!=expected.as_bytes(){return Err("RECEIPT_SUBSTITUTION_OR_REPLAY_HOLD".into());}
 let sig=bytes(s,64)?;
 if sig.len()!=64{return Err("SIGNATURE_SIZE_HOLD".into());}
 let k=bytes(key,8192)?;
 if k.is_empty(){return Err("PUBLIC_KEY_EMPTY_HOLD".into());}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"])
  .arg(key).arg("-in").arg(r).arg("-sigfile").arg(s)
  .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("DETACHED_SIGNATURE_INVALID_HOLD".into());}
 Ok(Claim{a,who:custodian.into(),challenge:challenge.into(),signature_digest:sha(&sig)?})
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("receipt"),6)=>{
   if a[5]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   Ok(receipt(&anchor(Path::new(&a[2]))?,&a[3],&a[4])?.trim_end_matches('\n').into())
  },
  (Some("verify"),8)=>{
   let x=verify(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),&a[6],&a[7])?;
   Ok(format!("SAPPHON291|1|signature=VALID_ED25519|custodian={}|challenge={}|anchor_sha256={}|anchor_head={}|signature_sha256={}|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",x.who,x.challenge,x.a.digest,x.a.head,x.signature_digest))
  },
  (Some("compare"),13)=>{
   let x=verify(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),&a[6],&a[12])?;
   let y=verify(Path::new(&a[7]),Path::new(&a[8]),Path::new(&a[9]),Path::new(&a[10]),&a[11],&a[12])?;
   let status=if x.who==y.who&&x.a.digest!=y.a.digest{"SAME_CUSTODIAN_EQUIVOCATION_HOLD"}
    else if x.a.who!=y.a.who{"DIFFERENT_WITNESS_UNRESOLVED_HOLD"}
    else if x.a.rows==y.a.rows&&x.a.head!=y.a.head{"SIGNED_SAME_HEIGHT_CONTRADICTION_HOLD"}
    else if x.a.digest==y.a.digest{"SIGNED_SOURCE_OWNED_AGREEMENT_HOLD"}
    else{"SIGNED_DIFFERENT_HEIGHT_UNRESOLVED_HOLD"};
   Ok(format!("SAPPHON291|1|comparison={status}|challenge={}|anchor_a_sha256={}|anchor_b_sha256={}|custodian_a={}|custodian_b={}|both_retained=true|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",x.challenge,x.a.digest,y.a.digest,x.who,y.who))
  },
  _=>Err("USAGE receipt <anchor> <custodian> <challenge_hex64> stdout | verify <receipt> <sig> <pubkey> <anchor> <custodian> <challenge_hex64> | compare <receiptA> <sigA> <pubA> <anchorA> <custodianA> <receiptB> <sigB> <pubB> <anchorB> <custodianB> <challenge_hex64>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]
mod tests{
 use super::*;
 fn sample()->Anchor{Anchor{who:"observerA".into(),rows:2,nonce:"a".repeat(64),head:"b".repeat(64),digest:"c".repeat(64)}}
 #[test]fn receipt_binds_all(){let r=receipt(&sample(),"custodian1",&"d".repeat(64)).unwrap();assert!(r.contains("anchor_head="));assert!(r.contains("independent_authentication=UNVERIFIED"));}
 #[test]fn nonce_is_required(){assert!(receipt(&sample(),"custodian1","bad").is_err());}
 #[test]fn safe_custodian(){assert!(receipt(&sample(),"../escape",&"d".repeat(64)).is_err());}
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
}
