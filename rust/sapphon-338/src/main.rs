//! SAPPHON-338 frozen signed-challenge prefix and retained highwater comparison.
//! Source-owned SHA-256 checks are NOT independent custody or Ed25519 revalidation.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(data:&[u8])->Result<String,String>{
 let mut c=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 c.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(data).map_err(|_|"SHA_INPUT_HOLD")?;
 let out=c.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !out.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(b)
}
fn field<'a>(t:&'a str,k:&str)->Option<&'a str>{let prefix=format!("{k}=");t.trim().split('|').find_map(|v|v.strip_prefix(&prefix))}
struct Chain{rows:Vec<String>,raw:Vec<u8>,head:String,first_cp:String,last_nonce:String}
fn chain(bin:&Path,dir:&Path,tip:&Path)->Result<Chain,String>{
 let p=dir.join("dual-history-challenges-337.log");
 let raw=read(&p,1048576)?;
 if raw.is_empty()||!raw.ends_with(b"\n"){return Err("SIGNED_CHALLENGE_HISTORY_TRUNCATED_HOLD".into());}
 let audit=Command::new(bin).arg("audit").arg(dir).output().map_err(|_|"NATIVE337_UNAVAILABLE_HOLD")?;
 let back=Command::new(bin).arg("readback").arg(dir).arg(tip).output().map_err(|_|"NATIVE337_UNAVAILABLE_HOLD")?;
 if !audit.status.success(){return Err("NATIVE337_AUDIT_REJECTED_HOLD".into());}
 if !back.status.success(){return Err("NATIVE337_READBACK_REJECTED_HOLD".into());}
 let a=String::from_utf8(audit.stdout).map_err(|_|"NATIVE337_UTF8_HOLD")?;
 let b=String::from_utf8(back.stdout).map_err(|_|"NATIVE337_UTF8_HOLD")?;
 let security=["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"];
 if a.lines().count()!=1||b.lines().count()!=1||
 !a.starts_with("SAPPHON337|1|audit=VALID_SOURCE_OWNED|")||
 !b.starts_with("SAPPHON337|1|readback=EXACT_SOURCE_OWNED|")||
 !security.iter().all(|x|a.contains(x)&&b.contains(x)){
  return Err("NATIVE337_SECURITY_SCHEMA_HOLD".into());
 }
 if read(&p,1048576)?!=raw{return Err("SIGNED_HISTORY_CHANGED_DURING_CHECK_HOLD".into());}
 let txt=String::from_utf8(raw.clone()).map_err(|_|"SIGNED_HISTORY_UTF8_HOLD")?;
 let rows:Vec<String>=txt.lines().map(str::to_owned).collect();
 let count=field(&a,"rows").ok_or("NATIVE337_ROWS_MISSING_HOLD")?.parse::<usize>().map_err(|_|"NATIVE337_ROWS_FORMAT_HOLD")?;
 let head=field(&a,"head").ok_or("NATIVE337_HEAD_MISSING_HOLD")?;
 let first_cp=rows.first().and_then(|r|r.split('|').nth(4)).ok_or("FIRST_CP_MISSING_HOLD")?;
 let last_nonce=rows.last().and_then(|r|r.split('|').nth(3)).ok_or("LAST_CHALLENGE_MISSING_HOLD")?;
 if rows.len()!=count||rows.is_empty()||rows.len()>1024||!hex(head)||!hex(first_cp)||!hex(last_nonce)||
 rows.last().and_then(|r|r.rsplit('|').next())!=Some(head){return Err("SIGNED_HISTORY_HEAD_INCONSISTENT_HOLD".into());}
 let cp=first_cp.to_owned();let nonce=last_nonce.to_owned();
 Ok(Chain{rows,raw,head:head.into(),first_cp:cp,last_nonce:nonce})
}
fn frozen(c:&Chain,nonce:&str)->Result<String,String>{
 if !hex(nonce){return Err("SESSION_NONCE_FORMAT_HOLD".into());}
 let body=format!("SAPPHON338CHECKPOINT|1|rows={}|head={}|prefix_sha256={}|first_frozen_dual_checkpoint_sha256={}|last_consumed_challenge={}|session_challenge={nonce}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",c.rows.len(),c.head,hash(&c.raw)?,c.first_cp,c.last_nonce);
 Ok(format!("{body}CHECKPOINT_SHA256|{}\n",hash(body.as_bytes())?))
}
struct Freeze{rows:usize,head:String,prefix:String,cp:String,last:String,nonce:String,seal:String}
fn parse(path:&Path)->Result<Freeze,String>{
 let txt=String::from_utf8(read(path,2048)?).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !txt.ends_with('\n')||txt.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into());}
 let ls:Vec<_>=txt.lines().collect();let f:Vec<_>=ls[0].split('|').collect();
 if f.len()!=17||f[0]!="SAPPHON338CHECKPOINT"||f[1]!="1"||
 f[8]!="custody=CALLER_RETAINED_UNVERIFIED"||f[9]!="independent_authentication=UNVERIFIED"||
 f[10]!="independent_witnesses=0"||f[11]!="quorum_authority=NONE"||
 f[12]!="admission=DENY"||f[13]!="winner=NONE"||
 f[14]!="recovery_authorized=false"||f[15]!="decision=HOLD"||f[16]!="watermark=.dlw"{
  return Err("CHECKPOINT_SCHEMA_HOLD".into());
 }
 let v=|i:usize,k:&str|->Result<String,String>{let s=f[i].strip_prefix(&format!("{k}=")).ok_or("CHECKPOINT_FIELD_LABEL_HOLD")?;if !hex(s){return Err("CHECKPOINT_FIELD_FORMAT_HOLD".into());}Ok(s.into())};
 let str_rows=f[2].strip_prefix("rows=").ok_or("CHECKPOINT_ROWS_LABEL_HOLD")?;
 let rows=str_rows.parse::<usize>().map_err(|_|"CHECKPOINT_ROWS_FORMAT_HOLD")?;
 if rows==0||rows>1024||rows.to_string()!=str_rows{return Err("CHECKPOINT_ROWS_BOUND_HOLD".into());}
 let seal=ls[1].strip_prefix("CHECKPOINT_SHA256|").ok_or("CHECKPOINT_SEAL_LABEL_HOLD")?;
 if !hex(seal)||hash(format!("{}\n",ls[0]).as_bytes())?!=seal{return Err("CHECKPOINT_SEAL_CHANGED_HOLD".into());}
 Ok(Freeze{rows,head:v(3,"head")?,prefix:v(4,"prefix_sha256")?,cp:v(5,"first_frozen_dual_checkpoint_sha256")?,last:v(6,"last_consumed_challenge")?,nonce:v(7,"session_challenge")?,seal:seal.into()})
}
fn verify(f:&Freeze,c:&Chain,nonce:&str)->Result<String,String>{
 if !hex(nonce)||nonce!=f.nonce{return Err("SESSION_CHALLENGE_MISMATCH_HOLD".into());}
 if c.rows.len()<f.rows{return Err("SIGNED_CHALLENGE_ROLLBACK_HOLD".into());}
 let historical=&c.rows[..f.rows];
 let last=historical[f.rows-1].split('|').nth(3).ok_or("HISTORICAL_LAST_CHALLENGE_MISSING_HOLD")?;
 if last!=f.last{return Err("HISTORICAL_CHALLENGE_REPLAY_OR_SUBSTITUTION_HOLD".into());}
 if historical[f.rows-1].rsplit('|').next()!=Some(f.head.as_str())||
 c.first_cp!=f.cp||
 hash((historical.join("\n")+"\n").as_bytes())?!=f.prefix{
  return Err("SIGNED_CHALLENGE_HISTORICAL_PREFIX_REWRITTEN_HOLD".into());
 }
 let classification=if c.rows.len()==f.rows{"EXACT_SIGNED_CHALLENGE_HISTORY_HOLD"}else{"APPEND_ONLY_SIGNED_CHALLENGE_EXTENSION_HOLD"};
 Ok(format!("SAPPHON338|1|verification={classification}|frozen_rows={}|current_rows={}|frozen_head={}|current_head={}|checkpoint_sha256={}|first_frozen_dual_checkpoint_sha256={}|session_challenge={nonce}|historical_prefix=EXACT_SOURCE_OWNED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",f.rows,c.rows.len(),f.head,c.head,f.seal,f.cp))
}
fn run(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("capture"),7) if a[6]=="stdout"=>
   Ok(frozen(&chain(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]))?,&a[5])?.trim_end().into()),
  (Some("verify"),7)=>{
   let f=parse(Path::new(&a[2]))?;let c=chain(Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]))?;
   verify(&f,&c,&a[6])
  },
  _=>Err("USAGE capture <rust337> <signed_registry337> <current_tip329> <session_nonce64> stdout | verify <frozen338> <rust329> <signed_registry329> <current_tip329> <session_nonce64>".into())
 }
}
fn main(){let args:Vec<_>=env::args().collect();match run(&args){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn known_sha(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn hash_shape(){assert!(hex(&"a".repeat(64)));assert!(!hex("a"));}
}
