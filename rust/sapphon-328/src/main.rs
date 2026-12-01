//! SAPPHON-328: source-owned dual-reference history reconciliation.
//! Frozen SAPPHON-327 issuer prefix + frozen SAPPHON-324 minority prefix.
//! Independent custody, quorum, winner, admission and recovery remain UNVERIFIED / HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(data:&[u8])->Result<String,String>{
 let mut c=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 c.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(data).map_err(|_|"SHA_STDIN_WRITE_HOLD")?;
 let o=c.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let v=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(v){return Err("SHA_FORMAT_HOLD".into());}Ok(v.into())
}
fn read(p:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut data=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut data).map_err(|_|"FILE_READ_HOLD")?;
 if data.len() as u64>limit{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(data)
}
fn field<'a>(text:&'a str,key:&str)->Option<&'a str>{
 let prefix=format!("{key}=");text.trim().split('|').find_map(|p|p.strip_prefix(&prefix))
}
fn native(bin:&Path,args:&[&Path],command:&str,nonce:Option<&str>)->Result<String,String>{
 let mut p=Command::new(bin);p.arg(command);
 for a in args{p.arg(a);}
 if let Some(n)=nonce{p.arg(n);}
 let output=p.output().map_err(|_|format!("NATIVE_{command}_UNAVAILABLE_HOLD"))?;
 if !output.status.success(){return Err(format!("NATIVE_{command}_REJECTED_HOLD"));}
 let s=String::from_utf8(output.stdout).map_err(|_|format!("NATIVE_{command}_UTF8_HOLD"))?;
 if s.lines().count()!=1{return Err(format!("NATIVE_{command}_LINE_COUNT_HOLD"));}
 let mandatory=["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"];
 if !mandatory.iter().all(|x|s.contains(x)){return Err(format!("NATIVE_{command}_SECURITY_FIELDS_HOLD"));}
 Ok(s)
}
struct Minority{rows:Vec<String>,head:String,freeze:String,bytes:Vec<u8>}
fn minority(bin324:&Path,registry:&Path,tip:&Path)->Result<Minority,String>{
 let source=registry.join("minority-challenges.log");
 let before=read(&source,1048576)?;
 if before.is_empty()||!before.ends_with(b"\n"){return Err("MINORITY_LEDGER_TRUNCATED_HOLD".into());}
 let audit=native(bin324,&[registry],"audit",None)?;
 let back=native(bin324,&[registry,tip],"readback",None)?;
 if !audit.starts_with("SAPPHON324|1|audit=VALID_SOURCE_OWNED|")||
    !back.starts_with("SAPPHON324|1|readback=EXACT_SOURCE_OWNED|"){
   return Err("MINORITY_NATIVE_AUDIT_SCHEMA_HOLD".into());
 }
 if read(&source,1048576)?!=before{return Err("MINORITY_LEDGER_CHANGED_DURING_AUDIT_HOLD".into());}
 let text=String::from_utf8(before.clone()).map_err(|_|"MINORITY_UTF8_HOLD")?;
 let rows:Vec<String>=text.lines().map(str::to_owned).collect();
 let count=field(&audit,"rows").ok_or("MINORITY_COUNT_MISSING_HOLD")?.parse::<usize>().map_err(|_|"MINORITY_COUNT_FORMAT_HOLD")?;
 let head=field(&audit,"head").ok_or("MINORITY_HEAD_MISSING_HOLD")?;
 let last=rows.last().and_then(|s|s.rsplit('|').next()).ok_or("MINORITY_EMPTY_HOLD")?;
 let freeze=rows.first().and_then(|s|s.split('|').nth(4)).ok_or("MINORITY_FREEZE_MISSING_HOLD")?;
 if rows.len()!=count||count==0||count>1024||!hex(head)||head!=last||!hex(freeze)||
   rows.iter().any(|s|s.split('|').nth(4)!=Some(freeze)){
  return Err("MINORITY_NATIVE_LEDGER_BINDING_HOLD".into());
 }
 let frozen_digest=freeze.to_owned();
 Ok(Minority{rows,head:head.into(),freeze:frozen_digest,bytes:before})
}
fn issuer(bin327:&Path,checkpoint:&Path,bin315:&Path,registry:&Path,anchor:&Path,nonce:&str)->Result<String,String>{
 let s=native(bin327,&[checkpoint,bin315,registry,anchor],"verify",Some(nonce))?;
 if !s.starts_with("SAPPHON327|1|verification=")||
    !["EXACT_ISSUER_HISTORY_HOLD","APPEND_ONLY_ISSUER_ROTATION_HOLD"].contains(&field(&s,"verification").unwrap_or(""))||
    field(&s,"session_challenge")!=Some(nonce)||
    !s.contains("|historical_prefix=EXACT_SOURCE_OWNED|"){
  return Err("ISSUER_HISTORICAL_PREFIX_NOT_VERIFIED_HOLD".into());
 }
 Ok(field(&s,"verification").unwrap_or("").into())
}
struct Freeze{issuer:String,rows:usize,head:String,prefix:String,minority:String,nonce:String,seal:String}
fn checkpoint_text(issuer_digest:&str,m:&Minority,nonce:&str)->Result<String,String>{
 if !hex(issuer_digest)||!hex(nonce){return Err("CHECKPOINT_INPUT_FORMAT_HOLD".into());}
 let prefix=sha(&m.bytes)?;
 let body=format!("SAPPHON328CHECKPOINT|1|issuer_checkpoint_sha256={issuer_digest}|minority_rows={}|minority_head={}|minority_prefix_sha256={prefix}|minority_original_freeze_sha256={}|session_challenge={nonce}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",m.rows.len(),m.head,m.freeze);
 Ok(format!("{body}CHECKPOINT_SHA256|{}\n",sha(body.as_bytes())?))
}
fn parse(p:&Path)->Result<Freeze,String>{
 let text=String::from_utf8(read(p,2048)?).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into());}
 let lines:Vec<_>=text.lines().collect();
 let parts:Vec<_>=lines[0].split('|').collect();
 if parts.len()!=17||parts[0]!="SAPPHON328CHECKPOINT"||parts[1]!="1"||
 parts[8]!="custody=CALLER_RETAINED_UNVERIFIED"||parts[9]!="independent_authentication=UNVERIFIED"||
 parts[10]!="independent_witnesses=0"||parts[11]!="quorum_authority=NONE"||
 parts[12]!="admission=DENY"||parts[13]!="winner=NONE"||
 parts[14]!="recovery_authorized=false"||parts[15]!="decision=HOLD"||parts[16]!="watermark=.dlw"{
  return Err("CHECKPOINT_SCHEMA_HOLD".into());
 }
 let digest=|pos:usize,name:&str|->Result<String,String>{
  let s=parts[pos].strip_prefix(&format!("{name}=")).ok_or("CHECKPOINT_FIELD_NAME_HOLD")?;
  if !hex(s){return Err("CHECKPOINT_FIELD_DIGEST_HOLD".into());}Ok(s.into())
 };
 let issuer=digest(2,"issuer_checkpoint_sha256")?;
 let number=parts[3].strip_prefix("minority_rows=").ok_or("CHECKPOINT_COUNT_LABEL_HOLD")?;
 let rows=number.parse::<usize>().map_err(|_|"CHECKPOINT_COUNT_FORMAT_HOLD")?;
 if rows==0||rows>1024||rows.to_string()!=number{return Err("CHECKPOINT_COUNT_BOUND_HOLD".into());}
 let head=digest(4,"minority_head")?;let prefix=digest(5,"minority_prefix_sha256")?;
 let minority=digest(6,"minority_original_freeze_sha256")?;
 let nonce=digest(7,"session_challenge")?;
 let seal=lines[1].strip_prefix("CHECKPOINT_SHA256|").ok_or("CHECKPOINT_SEAL_LABEL_HOLD")?;
 if !hex(seal)||sha(format!("{}\n",lines[0]).as_bytes())?!=seal{return Err("CHECKPOINT_SEAL_INVALID_HOLD".into());}
 Ok(Freeze{issuer,rows,head,prefix,minority,nonce,seal:seal.into()})
}
fn compare(f:&Freeze,issuer_checkpoint:&Path,m:&Minority,nonce:&str,issuer_class:&str)->Result<String,String>{
 if !hex(nonce)||nonce!=f.nonce{return Err("SESSION_CHALLENGE_MISMATCH_HOLD".into());}
 if sha(&read(issuer_checkpoint,2048)?)?!=f.issuer{return Err("FROZEN_ISSUER_CHECKPOINT_REPLACED_HOLD".into());}
 if m.rows.len()<f.rows{return Err("MINORITY_HISTORY_ROLLBACK_HOLD".into());}
 if m.rows[f.rows-1].rsplit('|').next()!=Some(f.head.as_str())||
 sha((m.rows[..f.rows].join("\n")+"\n").as_bytes())?!=f.prefix||
 m.freeze!=f.minority{
  return Err("MINORITY_ORIGINAL_PREFIX_REWRITTEN_HOLD".into());
 }
 let minority_class=if m.rows.len()==f.rows{"EXACT_MINORITY_PREFIX_HOLD"}else{"APPEND_ONLY_MINORITY_EXTENSION_HOLD"};
 Ok(format!("SAPPHON328|1|verification=DUAL_REFERENCE_RECONCILED_HOLD|issuer_class={issuer_class}|minority_class={minority_class}|checkpoint_sha256={}|frozen_minority_rows={}|current_minority_rows={}|minority_original_head={}|minority_current_head={}|minority_freeze_sha256={}|issuer_checkpoint_sha256={}|session_challenge={nonce}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
 f.seal,f.rows,m.rows.len(),f.head,m.head,f.minority,f.issuer))
}
fn execute(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("capture"),12) if a[11]=="stdout"=>{
   let n=&a[10];
   if !hex(n){return Err("SESSION_NONCE_FORMAT_HOLD".into());}
   let _=issuer(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),n)?;
   let m=minority(Path::new(&a[7]),Path::new(&a[8]),Path::new(&a[9]))?;
   Ok(checkpoint_text(&sha(&read(Path::new(&a[3]),2048)?)?,&m,n)?.trim_end().into())
  },
  (Some("verify"),12)=>{
   let frozen=parse(Path::new(&a[2]))?;
   let n=&a[11];
   if n!=&frozen.nonce{return Err("SESSION_CHALLENGE_MISMATCH_HOLD".into());}
   if sha(&read(Path::new(&a[4]),2048)?)?!=frozen.issuer{return Err("FROZEN_ISSUER_CHECKPOINT_REPLACED_HOLD".into());}
   let issuance=issuer(Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),Path::new(&a[7]),n)?;
   let m=minority(Path::new(&a[8]),Path::new(&a[9]),Path::new(&a[10]))?;
   compare(&frozen,Path::new(&a[4]),&m,n,&issuance)
  },
  _=>Err("USAGE capture <rust327> <issuer_cp327> <rust315> <issuer_registry> <issuer_tip315> <rust324> <minority_registry> <minority_tip324> <nonce64> stdout | verify <checkpoint328> <rust327> <issuer_cp327> <rust315> <issuer_registry> <issuer_tip315> <rust324> <minority_registry> <minority_tip324> <nonce64>".into())
 }
}
fn main(){let a:Vec<String>=env::args().collect();match execute(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn format_gate(){assert!(hex(&"b".repeat(64)));assert!(!hex("bad"));}
}
