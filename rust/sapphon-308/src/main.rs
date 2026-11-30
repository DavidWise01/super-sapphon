//! SAPPHON-308: externally *supplied* pinned signed-receipt history prefix.
//! External authenticity is NOT established. Evidence is source-owned; recovery HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("HASH_STDIN_HOLD")?.write_all(b).map_err(|_|"HASH_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"HASH_WAIT_HOLD")?;
 if !o.status.success(){return Err("HASH_FAILED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"HASH_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("HASH_EMPTY_HOLD")?;
 if !hex(h){return Err("HASH_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_OR_SIZE_HOLD".into());}
 let mut b=vec![];File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_RACE_HOLD".into());}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{
 let prefix=format!("{k}=");s.trim().split('|').find_map(|x|x.strip_prefix(&prefix))
}
struct History{rows:Vec<String>,head:String}
fn checked(native:&Path,archive:&Path,tip:&Path)->Result<History,String>{
 let log=archive.join("custody-pairs.log");
 let before=read(&log,1048576)?;
 if !before.ends_with(b"\n"){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let run=|mode:&str,extra:Option<&Path>|->Result<String,String>{
  let mut p=Command::new(native);p.arg(mode).arg(archive);if let Some(x)=extra{p.arg(x);}
  let o=p.output().map_err(|_|"NATIVE307_UNAVAILABLE_HOLD")?;
  if !o.status.success(){return Err(format!("NATIVE307_{mode}_REJECTED_HOLD"));}
  let t=String::from_utf8(o.stdout).map_err(|_|"NATIVE307_UTF8_HOLD")?;
  if t.lines().count()!=1||!t.starts_with("SAPPHON307|1|")||
   !["|independent_authentication=UNVERIFIED|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|t.contains(v)){
   return Err("NATIVE307_UNTRUSTED_HOLD".into());
  }Ok(t)
 };
 let audit=run("audit",None)?;
 if field(&audit,"audit")!=Some("VALID_SOURCE_OWNED"){return Err("NATIVE307_AUDIT_INVALID_HOLD".into());}
 let back=run("readback",Some(tip))?;
 if field(&back,"readback")!=Some("EXACT_SOURCE_OWNED"){return Err("NATIVE307_TIP_INVALID_HOLD".into());}
 if read(&log,1048576)?!=before{return Err("ARCHIVE_CHANGED_DURING_CHECK_HOLD".into());}
 let s=String::from_utf8(before).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let rows:Vec<String>=s.lines().map(str::to_owned).collect();
 let n=field(&audit,"rows").ok_or("AUDIT_COUNT_MISSING_HOLD")?.parse::<usize>().map_err(|_|"AUDIT_COUNT_INVALID_HOLD")?;
 let head=field(&audit,"head").ok_or("AUDIT_HEAD_MISSING_HOLD")?.to_owned();
 if n==0||n>1024||n!=rows.len()||!hex(&head)||rows.last().and_then(|x|x.rsplit('|').next())!=Some(head.as_str()){
  return Err("AUDIT_HEAD_OR_SIZE_MISMATCH_HOLD".into());
 }
 Ok(History{rows,head})
}
fn prefix_hash(rows:&[String])->Result<String,String>{sha(if rows.is_empty(){String::new()}else{rows.join("\n")+"\n"}.as_bytes())}
fn body(n:usize,head:&str,prefix:&str,nonce:&str)->Result<String,String>{
 if n==0||n>1024||![head,prefix,nonce].iter().all(|x|hex(x)){return Err("CHECKPOINT_FIELDS_HOLD".into());}
 Ok(format!("SAPPHON308CP|1|rows={n}|head={head}|prefix_sha256={prefix}|challenge={nonce}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n"))
}
fn capture(h:&History,nonce:&str)->Result<String,String>{
 let b=body(h.rows.len(),&h.head,&prefix_hash(&h.rows)?,nonce)?;
 Ok(format!("{b}CHECKPOINT_SHA256|{}\n",sha(b.as_bytes())?))
}
struct Checkpoint{rows:usize,head:String,prefix:String,nonce:String,digest:String}
fn checkpoint(path:&Path)->Result<Checkpoint,String>{
 let s=String::from_utf8(read(path,2048)?).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !s.ends_with('\n')||s.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into());}
 let lines:Vec<_>=s.lines().collect();let f:Vec<_>=lines[0].split('|').collect();
 if f.len()!=13||f[0]!="SAPPHON308CP"||f[1]!="1"||
 f[6]!="custody=CALLER_RETAINED_UNVERIFIED"||f[7]!="independent_authentication=UNVERIFIED"||
 f[8]!="admission=DENY"||f[9]!="winner=NONE"||f[10]!="recovery_authorized=false"||
 f[11]!="decision=HOLD"||f[12]!="watermark=.dlw"{return Err("CHECKPOINT_SCHEMA_HOLD".into());}
 let ns=f[2].strip_prefix("rows=").ok_or("CHECKPOINT_ROWS_HOLD")?;
 let n=ns.parse::<usize>().map_err(|_|"CHECKPOINT_ROWS_HOLD")?;
 if ns!=n.to_string(){return Err("CHECKPOINT_ROWS_CANONICAL_HOLD".into());}
 let head=f[3].strip_prefix("head=").ok_or("CHECKPOINT_HEAD_HOLD")?;
 let prefix=f[4].strip_prefix("prefix_sha256=").ok_or("CHECKPOINT_PREFIX_HOLD")?;
 let nonce=f[5].strip_prefix("challenge=").ok_or("CHECKPOINT_CHALLENGE_HOLD")?;
 let b=body(n,head,prefix,nonce)?;
 if b.trim_end_matches('\n')!=lines[0]{return Err("CHECKPOINT_NONCANONICAL_HOLD".into());}
 let h=lines[1].strip_prefix("CHECKPOINT_SHA256|").ok_or("CHECKPOINT_DIGEST_HOLD")?;
 if !hex(h)||sha(b.as_bytes())?!=h{return Err("CHECKPOINT_DIGEST_MISMATCH_HOLD".into());}
 Ok(Checkpoint{rows:n,head:head.into(),prefix:prefix.into(),nonce:nonce.into(),digest:h.into()})
}
fn verify(cp:&Checkpoint,h:&History,nonce:&str)->Result<String,String>{
 if cp.nonce!=nonce{return Err("CHALLENGE_MISMATCH_HOLD".into());}
 if h.rows.len()<cp.rows{return Err("ROLLBACK_BELOW_RECEIPT_HIGHWATER_HOLD".into());}
 let old=&h.rows[..cp.rows];
 if old.last().and_then(|x|x.rsplit('|').next())!=Some(cp.head.as_str())||prefix_hash(old)?!=cp.prefix{
  return Err("RECEIPT_ANCESTRY_SUBSTITUTION_HOLD".into());
 }
 let kind=if h.rows.len()==cp.rows{"EXACT_SOURCE_OWNED_PREFIX_HOLD"}else{"APPEND_ONLY_EXTENSION_HOLD"};
 Ok(format!("SAPPHON308|1|verification={kind}|checkpoint_sha256={}|checkpoint_rows={}|tip_rows={}|suffix_rows={}|checkpoint_head={}|tip_head={}|challenge={nonce}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",cp.digest,cp.rows,h.rows.len(),h.rows.len()-cp.rows,cp.head,h.head))
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("capture"),7)=>{
   if a[6]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   let h=checked(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]))?;
   Ok(capture(&h,&a[5])?.trim_end_matches('\n').into())
  },
  (Some("verify"),7)=>{
   let cp=checkpoint(Path::new(&a[2]))?;
   let h=checked(Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]))?;
   verify(&cp,&h,&a[6])
  },
  _=>Err("USAGE capture <rust307> <receipt-archive> <current-tip-anchor> <challenge64> stdout | verify <checkpoint> <rust307> <receipt-archive> <current-tip-anchor> <challenge64>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn hash_known(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn reject_nonce(){assert!(body(1,&"a".repeat(64),&"b".repeat(64),"short").is_err());}
 #[test]fn no_recovery(){assert!(body(1,&"a".repeat(64),&"b".repeat(64),&"c".repeat(64)).unwrap().contains("recovery_authorized=false"));}
 #[test]fn exact_prefix(){let h=History{rows:vec!["x|hash".into()],head:"hash".into()};let cp=Checkpoint{rows:1,head:"hash".into(),prefix:prefix_hash(&h.rows).unwrap(),nonce:"c".repeat(64),digest:"d".repeat(64)};assert!(verify(&cp,&h,&"c".repeat(64)).unwrap().contains("EXACT_SOURCE_OWNED_PREFIX_HOLD"));}
}
