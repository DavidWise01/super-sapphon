//! SAPPHON-320: frozen historical prefix of SAPPHON-319 source-owned paired receipts.
//! SHA-256 structural ancestry, not authenticated outside custody. Always HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(b).map_err(|_|"SHA_INPUT_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,max:u64)->Result<Vec<u8>,String>{
 let meta=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !meta.is_file()||meta.file_type().is_symlink()||meta.len()>max{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut v=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(max+1).read_to_end(&mut v).map_err(|_|"FILE_READ_HOLD")?;
 if v.len() as u64>max{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(v)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{
 let marker=format!("{k}=");s.trim_end_matches('\n').split('|').find_map(|part|part.strip_prefix(&marker))
}
struct Audited{rows:Vec<String>,head:String,bytes:Vec<u8>}
fn audited(binary:&Path,dir:&Path,tip:&Path)->Result<Audited,String>{
 let source=dir.join("custody-receipt-pairs.log");
 let bytes=read(&source,1048576)?;
 if bytes.is_empty()||!bytes.ends_with(b"\n"){return Err("LEDGER_EMPTY_OR_TRUNCATED_HOLD".into());}
 let call=|command:&str,anchor:Option<&Path>|->Result<String,String>{
  let mut p=Command::new(binary);
  p.arg(command).arg(dir);
  if let Some(path)=anchor{p.arg(path);}
  let out=p.output().map_err(|_|"NATIVE319_UNAVAILABLE_HOLD")?;
  if !out.status.success(){return Err(format!("NATIVE319_{command}_REJECTED_HOLD"));}
  String::from_utf8(out.stdout).map_err(|_|"NATIVE319_UTF8_HOLD".into())
 };
 let audit=call("audit",None)?;
 let exact=call("readback",Some(tip))?;
 if audit.lines().count()!=1||exact.lines().count()!=1||
  !audit.starts_with("SAPPHON319|1|audit=VALID_SOURCE_OWNED|")||
  !exact.starts_with("SAPPHON319|1|readback=EXACT_SOURCE_OWNED|")||
  !["|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|audit.contains(x)&&exact.contains(x)){
   return Err("NATIVE319_SECURITY_SCHEMA_HOLD".into());
 }
 if read(&source,1048576)?!=bytes{return Err("LEDGER_CHANGED_DURING_AUDIT_HOLD".into());}
 let s=String::from_utf8(bytes.clone()).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let rows:Vec<String>=s.lines().map(str::to_owned).collect();
 let n=field(&audit,"rows").ok_or("NATIVE319_COUNT_MISSING_HOLD")?.parse::<usize>().map_err(|_|"NATIVE319_COUNT_FORMAT_HOLD")?;
 let head=field(&audit,"head").ok_or("NATIVE319_HEAD_MISSING_HOLD")?;
 if rows.is_empty()||rows.len()>1024||rows.len()!=n||!h64(head)||
 rows.last().and_then(|s|s.rsplit('|').next())!=Some(head)||
 field(&exact,"rows")!=field(&audit,"rows")||field(&exact,"head")!=Some(head){
  return Err("NATIVE319_AUDIT_INCONSISTENT_HOLD".into());
 }
 Ok(Audited{rows,head:head.into(),bytes})
}
fn snapshot_text(ledger:&Audited,nonce:&str)->Result<String,String>{
 if !h64(nonce){return Err("SESSION_NONCE_INVALID_HOLD".into());}
 let last=ledger.rows.last().ok_or("NO_LEDGER_ROWS_HOLD")?;
 let latest_challenge=last.split('|').nth(3).ok_or("LATEST_CHALLENGE_MISSING_HOLD")?;
 if !h64(latest_challenge){return Err("LATEST_CHALLENGE_INVALID_HOLD".into());}
 let body=format!("SAPPHON320CP|1|rows={}|head={}|prefix_sha256={}|last_receipt_challenge={latest_challenge}|session_challenge={nonce}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",
 ledger.rows.len(),ledger.head,hash(&ledger.bytes)?);
 Ok(format!("{body}CHECKPOINT_SHA256|{}\n",hash(body.as_bytes())?))
}
struct Frozen{count:usize,head:String,prefix:String,last_nonce:String,challenge:String,seal:String}
fn parse(p:&Path)->Result<Frozen,String>{
 let txt=String::from_utf8(read(p,2048)?).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !txt.ends_with('\n')||txt.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into());}
 let ls:Vec<_>=txt.lines().collect();let fields:Vec<_>=ls[0].split('|').collect();
 // header 2 + rows, head, prefix, last_challenge, session_challenge = 7,
 // security fields custody, authentication, witnesses, quorum, admission, winner,
 // recovery, decision, watermark = 9; total 16.
 if fields.len()!=16||fields[0]!="SAPPHON320CP"||fields[1]!="1"||
 fields[7]!="custody=CALLER_RETAINED_UNVERIFIED"||fields[8]!="independent_authentication=UNVERIFIED"||
 fields[9]!="independent_witnesses=0"||fields[10]!="quorum_authority=NONE"||
 fields[11]!="admission=DENY"||fields[12]!="winner=NONE"||
 fields[13]!="recovery_authorized=false"||fields[14]!="decision=HOLD"||fields[15]!="watermark=.dlw"{
  return Err("CHECKPOINT_SCHEMA_HOLD".into());
 }
 let number=fields[2].strip_prefix("rows=").ok_or("CHECKPOINT_ROW_LABEL_HOLD")?;
 let count=number.parse::<usize>().map_err(|_|"CHECKPOINT_COUNT_FORMAT_HOLD")?;
 if count==0||count>1024||count.to_string()!=number{return Err("CHECKPOINT_COUNT_INVALID_HOLD".into());}
 let dig=|i:usize,k:&str|->Result<String,String>{
  let val=fields[i].strip_prefix(&format!("{k}=")).ok_or("CHECKPOINT_FIELD_LABEL_HOLD")?;
  if !h64(val){return Err("CHECKPOINT_HASH_FORMAT_HOLD".into());}Ok(val.into())
 };
 let head=dig(3,"head")?;let prefix=dig(4,"prefix_sha256")?;
 let last_nonce=dig(5,"last_receipt_challenge")?;let challenge=dig(6,"session_challenge")?;
 let seal=ls[1].strip_prefix("CHECKPOINT_SHA256|").ok_or("CHECKPOINT_SEAL_HOLD")?;
 if !h64(seal)||hash(format!("{}\n",ls[0]).as_bytes())?!=seal{return Err("CHECKPOINT_DIGEST_OR_CANONICAL_HOLD".into());}
 Ok(Frozen{count,head,prefix,last_nonce,challenge,seal:seal.into()})
}
fn verify(check:&Frozen,ledger:&Audited,nonce:&str)->Result<String,String>{
 if !h64(nonce)||nonce!=check.challenge{return Err("SESSION_CHALLENGE_MISMATCH_HOLD".into());}
 if ledger.rows.len()<check.count{return Err("ROLLBACK_BELOW_FROZEN_RECEIPT_HIGHWATER_HOLD".into());}
 let historical=&ledger.rows[..check.count];
 let last=&historical[check.count-1];
 let original_challenge=last.split('|').nth(3).ok_or("HISTORICAL_CHALLENGE_MISSING_HOLD")?;
 if original_challenge!=check.last_nonce{return Err("HISTORICAL_CHALLENGE_ANCESTRY_MISMATCH_HOLD".into());}
 if last.rsplit('|').next()!=Some(check.head.as_str())||
  hash((historical.join("\n")+"\n").as_bytes())?!=check.prefix{
  return Err("HISTORICAL_RECEIPT_PREFIX_CONFLICT_HOLD".into());
 }
 let verification=if ledger.rows.len()==check.count{"EXACT_FROZEN_RECEIPT_HIGHWATER_HOLD"}else{"APPEND_ONLY_RECEIPT_EXTENSION_HOLD"};
 Ok(format!("SAPPHON320|1|verification={verification}|checkpoint_sha256={}|checkpoint_rows={}|current_rows={}|suffix_rows={}|checkpoint_head={}|current_head={}|frozen_last_challenge={}|session_challenge={nonce}|retained_prefix=EXACT_SOURCE_OWNED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
 check.seal,check.count,ledger.rows.len(),ledger.rows.len()-check.count,check.head,ledger.head,check.last_nonce))
}
fn run(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("capture"),7)=>{
   if a[6]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   let h=audited(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]))?;
   Ok(snapshot_text(&h,&a[5])?.trim_end().into())
  },
  (Some("verify"),7)=>{
   let check=parse(Path::new(&a[2]))?;
   let h=audited(Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]))?;
   verify(&check,&h,&a[6])
  },
  _=>Err("USAGE capture <rust319> <receipt_registry> <detached_tip319> <session_nonce64> stdout | verify <checkpoint320> <rust319> <receipt_registry> <detached_tip319> <session_nonce64>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn digest_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn nonce_format(){assert!(h64(&"f".repeat(64)));assert!(!h64("f"));}
}
