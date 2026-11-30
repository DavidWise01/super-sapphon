//! SAPPHON-297: signed checkpoint challenges, verified upstream inclusion, HOLD.
//! Synthetic enrollment statements and signatures prove key possession only.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn ident(s:&str)->bool{!s.is_empty()&&s.len()<=40&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn hash(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_SPAWN_HOLD")?;
 p.stdin.take().ok_or("HASH_STDIN_HOLD")?.write_all(b).map_err(|_|"HASH_WRITE_HOLD")?;
 let out=p.wait_with_output().map_err(|_|"HASH_WAIT_HOLD")?;
 if !out.status.success(){return Err("HASH_FAILURE_HOLD".into());}
 let text=String::from_utf8(out.stdout).map_err(|_|"HASH_ENCODING_HOLD")?;
 let result=text.split_whitespace().next().ok_or("HASH_EMPTY_HOLD")?;
 if !h64(result){return Err("HASH_FORMAT_HOLD".into());}
 Ok(result.into())
}
fn file(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_OR_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_CHANGED_HOLD".into());}Ok(b)
}
fn strfile(p:&Path,cap:u64)->Result<String,String>{String::from_utf8(file(p,cap)?).map_err(|_|"FILE_UTF8_HOLD".into())}
fn enrollment(path:&Path,who:&str,key:&Path)->Result<String,String>{
 if !ident(who){return Err("CUSTODIAN_ID_HOLD".into());}
 let text=strfile(path,2048)?;
 if !text.ends_with('\n')||text.lines().count()!=2{return Err("ENROLLMENT_LINES_HOLD".into());}
 let parts:Vec<_>=text.lines().collect();
 let body=format!("SAPPHON292|1|custodian={who}|public_key_sha256={}|enrollment=SOURCE_OWNED|independent_authentication=UNVERIFIED|admission=DENY|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",hash(&file(key,8192)?)?);
 if body.trim_end_matches('\n')!=parts[0]{return Err("ENROLLMENT_PIN_OR_IDENTITY_HOLD".into());}
 let actual=parts[1].strip_prefix("ENROLLMENT_SHA256|").ok_or("ENROLLMENT_DIGEST_FORMAT_HOLD")?;
 if !h64(actual)||actual!=hash(body.as_bytes())?{return Err("ENROLLMENT_DIGEST_MISMATCH_HOLD".into());}
 Ok(actual.to_owned())
}
fn receipt(proof:&Path,enrolled:&Path,who:&str,pubkey:&Path,nonce:&str)->Result<String,String>{
 if !h64(nonce){return Err("CHALLENGE_NONCE_HOLD".into());}
 let ed=enrollment(enrolled,who,pubkey)?;
 let pd=hash(&file(proof,4096)?)?;
 Ok(format!("SAPPHON297|1|custodian={who}|challenge={nonce}|proof_sha256={pd}|enrollment_sha256={ed}|purpose=CHECKPOINT_INCLUSION_CUSTODY|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n"))
}
fn signature(rec:&Path,sig:&Path,key:&Path)->Result<(),String>{
 let s=file(sig,64)?;
 if s.len()!=64{return Err("SIGNATURE_SIZE_HOLD".into());}
 if file(key,8192)?.is_empty(){return Err("PUBLIC_KEY_EMPTY_HOLD".into());}
 let out=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"]).arg(key).arg("-in").arg(rec).arg("-sigfile").arg(sig).output().map_err(|_|"OPENSSL_MISSING_HOLD")?;
 if !out.status.success(){return Err("SIGNATURE_INVALID_HOLD".into());}
 Ok(())
}
fn field<'a>(line:&'a str,name:&str)->Option<&'a str>{
 let needle=format!("{name}=");line.split('|').find_map(|p|p.strip_prefix(&needle))
}
fn verified_receipt(rec:&Path,sig:&Path,pubkey:&Path)->Result<(String,String,String),String>{
 let text=strfile(rec,2048)?;
 if !text.ends_with('\n')||text.lines().count()!=1{return Err("CHALLENGE_LINES_HOLD".into());}
 let f:Vec<_>=text.trim_end_matches('\n').split('|').collect();
 if f.len()!=12||f[0]!="SAPPHON297"||f[1]!="1"{return Err("CHALLENGE_SCHEMA_HOLD".into());}
 let who=field(&text,"custodian").ok_or("CUSTODIAN_FIELD_HOLD")?;
 let nonce=field(&text,"challenge").ok_or("NONCE_FIELD_HOLD")?;
 let proof=field(&text,"proof_sha256").ok_or("PROOF_FIELD_HOLD")?;
 let en=field(&text,"enrollment_sha256").ok_or("ENROLLMENT_FIELD_HOLD")?;
 if !ident(who)||![nonce,proof,en].iter().all(|s|h64(s)){return Err("CHALLENGE_FIELDS_HOLD".into());}
 let exact=format!("SAPPHON297|1|custodian={who}|challenge={nonce}|proof_sha256={proof}|enrollment_sha256={en}|purpose=CHECKPOINT_INCLUSION_CUSTODY|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if text!=exact{return Err("NONCANONICAL_CHALLENGE_HOLD".into());}
 signature(rec,sig,pubkey)?;
 Ok((who.into(),nonce.into(),proof.into()))
}
fn native296(bin:&Path,proof:&Path,checkpoint:&Path,bin294:&Path,archive:&Path,anchor:&Path,inclusion_nonce:&str)->Result<(),String>{
 let o=Command::new(bin).arg("verify").arg(proof).arg(checkpoint).arg(bin294).arg(archive).arg(anchor).arg(inclusion_nonce).output().map_err(|_|"RUST296_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("UPSTREAM_INCLUSION_REJECTED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"UPSTREAM_ENCODING_HOLD")?;
 if s.lines().count()!=1||!s.starts_with("SAPPHON296|1|verification=EXACT_SOURCE_OWNED_INCLUSION|")||
 !s.contains("|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|"){return Err("UPSTREAM_RESULT_UNTRUSTED_HOLD".into());}
 Ok(())
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("challenge"),8)=>{
   if a[7]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   Ok(receipt(Path::new(&a[2]),Path::new(&a[3]),&a[4],Path::new(&a[5]),&a[6])?.trim_end_matches('\n').into())
  },
  (Some("verify"),15)=>{
   // receipt signature proof checkpoint rust296 rust294 archive anchor inclusionNonce enrollment who key custodyNonce
   let rec=Path::new(&a[2]);let sig=Path::new(&a[3]);let proof=Path::new(&a[4]);let checkpoint=Path::new(&a[5]);
   let key=Path::new(&a[13]);let expected=receipt(proof,Path::new(&a[11]),&a[12],key,&a[14])?;
   if file(rec,2048)?!=expected.as_bytes(){return Err("CHALLENGE_BINDING_OR_REPLAY_HOLD".into());}
   signature(rec,sig,key)?;
   native296(Path::new(&a[6]),proof,checkpoint,Path::new(&a[7]),Path::new(&a[8]),Path::new(&a[9]),&a[10])?;
   Ok(format!("SAPPHON297|1|signature=VALID_ED25519|custodian={}|challenge={}|proof_sha256={}|receipt_sha256={}|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",a[12],a[14],hash(&file(proof,4096)?)?,hash(&file(rec,2048)?)?))
  },
  (Some("compare"),8)=>{
   let x=verified_receipt(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]))?;
   let y=verified_receipt(Path::new(&a[5]),Path::new(&a[6]),Path::new(&a[7]))?;
   let kind=if x.1==y.1&&x.2!=y.2{"REPLAYED_CHALLENGE_SIGNED_FORK_HOLD"}
    else if x.1==y.1{"DUPLICATE_CHALLENGE_HOLD"}
    else if x.2!=y.2{"DISTINCT_CHALLENGE_DIVERGENT_PROOFS_HOLD"}
    else{"DISTINCT_CHALLENGE_SAME_PROOF_SOURCE_OWNED_HOLD"};
   Ok(format!("SAPPHON297|1|comparison={kind}|custodian_a={}|custodian_b={}|challenge_a={}|challenge_b={}|proof_a_sha256={}|proof_b_sha256={}|both_retained=true|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",x.0,y.0,x.1,y.1,x.2,y.2))
  },
  _=>Err("USAGE challenge <proof> <enroll> <custodian> <pubkey> <nonce64> stdout | verify <receipt> <signature> <proof> <checkpoint> <rust296> <rust294> <archive> <anchor> <inclusion_nonce> <enrollment> <custodian> <public_key> <custody_nonce> | compare <receiptA> <sigA> <pubA> <receiptB> <sigB> <pubB>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn standard_sha256(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn identity_format(){assert!(ident("custody_A"));assert!(!ident("../bad"));}
 #[test]fn nonce_format(){assert!(h64(&"f".repeat(64)));assert!(!h64("bad"));}
 #[test]fn wrong_usage_fail_closed(){assert!(operate(&["sapphon".into(),"verify".into()]).is_err());}
}
