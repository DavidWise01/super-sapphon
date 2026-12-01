//! SAPPHON-336: frozen issuer-key history + SAPPHON-334 signed-minority observation
//! history, both checked against unchanged original prefixes. Source-owned HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|c|c.is_ascii_hexdigit()&&!c.is_ascii_uppercase())}
fn hash(bytes:&[u8])->Result<String,String>{
 let mut c=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 c.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(bytes).map_err(|_|"SHA_INPUT_HOLD")?;
 let o=c.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let txt=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=txt.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(b)
}
fn field<'a>(line:&'a str,k:&str)->Option<&'a str>{
 let p=format!("{k}=");line.split('|').find_map(|s|s.strip_prefix(&p))
}
struct Chain{rows:Vec<String>,head:String,raw:Vec<u8>,freeze:String}
fn minority(bin334:&Path,dir:&Path,tip:&Path)->Result<Chain,String>{
 let path=dir.join("signed-minority-challenges-334.log");
 let b=read(&path,1048576)?;
 if b.is_empty()||!b.ends_with(b"\n"){return Err("MINORITY_HISTORY_TRUNCATED_HOLD".into());}
 let out=Command::new(bin334).arg("audit").arg(dir).output().map_err(|_|"NATIVE334_UNAVAILABLE_HOLD")?;
 let back=Command::new(bin334).arg("readback").arg(dir).arg(tip).output().map_err(|_|"NATIVE334_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE334_AUDIT_REJECTED_HOLD".into());}
 if !back.status.success(){return Err("NATIVE334_DETACHED_HIGHWATER_CHANGED_HOLD".into());}
 let audit=String::from_utf8(out.stdout).map_err(|_|"NATIVE334_UTF8_HOLD")?;
 let retained=String::from_utf8(back.stdout).map_err(|_|"NATIVE334_UTF8_HOLD")?;
 let requirements=["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"];
 if audit.lines().count()!=1||retained.lines().count()!=1||
 !audit.starts_with("SAPPHON334|1|audit=VALID_SOURCE_OWNED|")||
 !retained.starts_with("SAPPHON334|1|readback=EXACT_SOURCE_OWNED|")||
 !requirements.iter().all(|x|audit.contains(x)&&retained.contains(x)){
  return Err("NATIVE334_SECURITY_FIELDS_HOLD".into());
 }
 if read(&path,1048576)?!=b{return Err("MINORITY_HISTORY_CHANGED_DURING_READBACK_HOLD".into());}
 let t=String::from_utf8(b.clone()).map_err(|_|"MINORITY_UTF8_HOLD")?;
 let rows:Vec<String>=t.lines().map(str::to_owned).collect();
 let count=field(&audit,"rows").ok_or("MINORITY_ROWS_HOLD")?.parse::<usize>().map_err(|_|"MINORITY_ROWS_FORMAT_HOLD")?;
 let head=field(&audit,"head").ok_or("MINORITY_HEAD_HOLD")?;
 let freeze=rows.first().and_then(|r|r.split('|').nth(4)).ok_or("MINORITY_FREEZE_HOLD")?;
 if rows.is_empty()||rows.len()>1024||rows.len()!=count||!hex(head)||!hex(freeze)||
 rows.last().and_then(|r|r.rsplit('|').next())!=Some(head)||
 rows.iter().any(|r|r.split('|').nth(4)!=Some(freeze)){
  return Err("MINORITY_HISTORY_AUDIT_MISMATCH_HOLD".into());
 }
 let fixed=freeze.to_owned();
 Ok(Chain{rows,head:head.into(),raw:b,freeze:fixed})
}
fn issuer(bin327:&Path,cp327:&Path,bin315:&Path,issuer_registry:&Path,tip315:&Path,nonce:&str)->Result<String,String>{
 let output=Command::new(bin327).arg("verify").arg(cp327).arg(bin315)
  .arg(issuer_registry).arg(tip315).arg(nonce).output().map_err(|_|"NATIVE327_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("NATIVE327_ORIGINAL_ISSUER_PREFIX_REJECTED_HOLD".into());}
 let s=String::from_utf8(output.stdout).map_err(|_|"NATIVE327_UTF8_HOLD")?;
 if s.lines().count()!=1||!s.starts_with("SAPPHON327|1|verification=")||
 !["|historical_prefix=EXACT_SOURCE_OWNED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|s.contains(x)){
  return Err("NATIVE327_SECURITY_FIELDS_HOLD".into());
 }
 let status=field(&s,"verification").ok_or("NATIVE327_STATUS_HOLD")?;
 if !["EXACT_ISSUER_HISTORY_HOLD","APPEND_ONLY_ISSUER_ROTATION_HOLD"].contains(&status){
  return Err("NATIVE327_CLASS_UNTRUSTED_HOLD".into());
 }
 Ok(status.into())
}
struct Frozen{issuer:String,rows:usize,head:String,prefix:String,freeze:String,nonce:String,seal:String}
fn checkpoint(c:&Chain,issuer_hash:&str,nonce:&str)->Result<String,String>{
 if !hex(issuer_hash)||!hex(nonce){return Err("CHECKPOINT_INPUT_HOLD".into());}
 let body=format!("SAPPHON336CHECKPOINT|1|frozen_issuer327_sha256={issuer_hash}|minority_rows={}|minority_head={}|minority_prefix_sha256={}|original_minority_freeze_sha256={}|session_challenge={nonce}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",c.rows.len(),c.head,hash(&c.raw)?,c.freeze);
 Ok(format!("{body}CHECKPOINT_SHA256|{}\n",hash(body.as_bytes())?))
}
fn parse(p:&Path)->Result<Frozen,String>{
 let t=String::from_utf8(read(p,2048)?).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into());}
 let lines:Vec<_>=t.lines().collect();let f:Vec<_>=lines[0].split('|').collect();
 if f.len()!=17||f[0]!="SAPPHON336CHECKPOINT"||f[1]!="1"||
 f[8]!="custody=CALLER_RETAINED_UNVERIFIED"||f[9]!="independent_authentication=UNVERIFIED"||
 f[10]!="independent_witnesses=0"||f[11]!="quorum_authority=NONE"||
 f[12]!="admission=DENY"||f[13]!="winner=NONE"||
 f[14]!="recovery_authorized=false"||f[15]!="decision=HOLD"||f[16]!="watermark=.dlw"{
  return Err("CHECKPOINT_SCHEMA_HOLD".into());
 }
 let v=|i:usize,k:&str|->Result<String,String>{
  let d=f[i].strip_prefix(&format!("{k}=")).ok_or("CHECKPOINT_FIELD_NAME_HOLD")?;
  if !hex(d){return Err("CHECKPOINT_DIGEST_INVALID_HOLD".into());}Ok(d.into())
 };
 let count=f[3].strip_prefix("minority_rows=").ok_or("CHECKPOINT_COUNT_HOLD")?;
 let rows=count.parse::<usize>().map_err(|_|"CHECKPOINT_COUNT_FORMAT_HOLD")?;
 if rows==0||rows>1024||rows.to_string()!=count{return Err("CHECKPOINT_COUNT_BOUND_HOLD".into());}
 let seal=lines[1].strip_prefix("CHECKPOINT_SHA256|").ok_or("CHECKPOINT_SEAL_LABEL_HOLD")?;
 if !hex(seal)||hash(format!("{}\n",lines[0]).as_bytes())?!=seal{return Err("CHECKPOINT_SEAL_REWRITTEN_HOLD".into());}
 Ok(Frozen{issuer:v(2,"frozen_issuer327_sha256")?,rows,head:v(4,"minority_head")?,
  prefix:v(5,"minority_prefix_sha256")?,freeze:v(6,"original_minority_freeze_sha256")?,
  nonce:v(7,"session_challenge")?,seal:seal.into()})
}
fn verify(f:&Frozen,c:&Chain,nonce:&str,issuer_status:&str)->Result<String,String>{
 if !hex(nonce)||nonce!=f.nonce{return Err("SESSION_CHALLENGE_CHANGED_HOLD".into());}
 if c.rows.len()<f.rows{return Err("MINORITY_OBSERVATION_ROLLBACK_HOLD".into());}
 if c.rows[f.rows-1].rsplit('|').next()!=Some(f.head.as_str())||
 c.freeze!=f.freeze||
 hash((c.rows[..f.rows].join("\n")+"\n").as_bytes())?!=f.prefix{
  return Err("MINORITY_ORIGINAL_HIGHWATER_REWRITTEN_HOLD".into());
 }
 let m=if c.rows.len()==f.rows{"EXACT_MINORITY_OBSERVATIONS_HOLD"}else{"APPEND_ONLY_MINORITY_OBSERVATIONS_HOLD"};
 Ok(format!("SAPPHON336|1|verification=DUAL_HISTORICAL_HIGHWATER_HOLD|issuer_class={issuer_status}|minority_class={m}|frozen_minority_rows={}|current_minority_rows={}|original_minority_head={}|current_minority_head={}|issuer_checkpoint_sha256={}|original_minority_freeze_sha256={}|checkpoint_sha256={}|caller_retained_references=2|independently_authenticated_references=0|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
 f.rows,c.rows.len(),f.head,c.head,f.issuer,f.freeze,f.seal))
}
fn execute(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("capture"),12) if a[11]=="stdout"=>{
   if !hex(&a[10]){return Err("CHALLENGE_FORMAT_HOLD".into());}
   let _=issuer(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),&a[10])?;
   let minor=minority(Path::new(&a[7]),Path::new(&a[8]),Path::new(&a[9]))?;
   Ok(checkpoint(&minor,&hash(&read(Path::new(&a[3]),2048)?)?,&a[10])?.trim_end().into())
  },
  (Some("verify"),12)=>{
   let cp=parse(Path::new(&a[2]))?;
   let nonce=&a[11];
   if nonce!=&cp.nonce{return Err("SESSION_CHALLENGE_CHANGED_HOLD".into());}
   if hash(&read(Path::new(&a[4]),2048)?)?!=cp.issuer{return Err("ORIGINAL_ISSUER_CHECKPOINT_REPLACED_HOLD".into());}
   let status=issuer(Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),Path::new(&a[7]),nonce)?;
   let minor=minority(Path::new(&a[8]),Path::new(&a[9]),Path::new(&a[10]))?;
   verify(&cp,&minor,nonce,&status)
  },
  _=>Err("USAGE capture <rust327> <issuer327_cp> <rust315> <issuer_registry315> <issuer_current_tip315> <rust334> <minority_registry334> <minority_current_tip334> <session_nonce64> stdout | verify <cp336> <rust327> <issuer327_cp> <rust315> <issuer_registry315> <issuer_current_tip315> <rust334> <minority_registry334> <minority_current_tip334> <session_nonce64>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match execute(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn known_hash(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn hash_format(){assert!(hex(&"a".repeat(64)));assert!(!hex("a"));}
}
