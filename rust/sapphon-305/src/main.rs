//! SAPPHON-305 — source-owned issuance ancestry and detached checkpoint verification.
//! Does not authenticate external custody; always denies quorum and recovery.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn digest(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_OUTPUT_HOLD")?;
 let v=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(v){return Err("SHA_FORMAT_HOLD".into());}Ok(v.to_owned())
}
fn read(p:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(max+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>max{return Err("FILE_RACE_OR_SIZE_HOLD".into());}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{
 let prefix=format!("{k}=");s.trim_end_matches('\n').split('|').find_map(|x|x.strip_prefix(&prefix))
}
#[derive(Clone)]
struct History{rows:Vec<String>,head:String}
fn checked(b304:&Path,dir:&Path,tip_anchor:&Path)->Result<History,String>{
 let log=dir.join("challenges.log");
 let before=read(&log,1048576)?;
 if !before.ends_with(b"\n"){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let invoke=|mode:&str,extra:Option<&Path>|->Result<String,String>{
  let mut p=Command::new(b304);p.arg(mode).arg(dir);if let Some(x)=extra{p.arg(x);}
  let o=p.output().map_err(|_|"NATIVE304_UNAVAILABLE_HOLD")?;
  if !o.status.success(){return Err(format!("NATIVE304_{mode}_REJECTED_HOLD"));}
  let t=String::from_utf8(o.stdout).map_err(|_|"NATIVE304_OUTPUT_HOLD")?;
  if t.lines().count()!=1||!t.starts_with("SAPPHON304|1|")||
   !["|independent_authentication=UNVERIFIED|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|t.contains(v)){
   return Err("NATIVE304_UNTRUSTED_HOLD".into());
  }
  Ok(t)
 };
 let audit=invoke("audit",None)?;
 if field(&audit,"audit")!=Some("VALID_SOURCE_OWNED"){return Err("AUDIT_INVALID_HOLD".into());}
 let back=invoke("readback",Some(tip_anchor))?;
 if field(&back,"readback")!=Some("EXACT_SOURCE_OWNED"){return Err("TIP_ANCHOR_INVALID_HOLD".into());}
 if read(&log,1048576)?!=before{return Err("LEDGER_CHANGED_DURING_CHECK_HOLD".into());}
 let text=String::from_utf8(before).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let lines:Vec<String>=text.lines().map(str::to_owned).collect();
 let n=field(&audit,"rows").ok_or("ROW_COUNT_MISSING_HOLD")?.parse::<usize>().map_err(|_|"ROW_COUNT_INVALID_HOLD")?;
 let head=field(&audit,"head").ok_or("HIGHWATER_MISSING_HOLD")?.to_owned();
 if n!=lines.len()||n==0||n>1024||!hex(&head)||lines.last().and_then(|x|x.rsplit('|').next())!=Some(head.as_str()){
  return Err("AUDIT_HIGHWATER_CONFLICT_HOLD".into());
 }
 Ok(History{rows:lines,head})
}
fn prefix_hash(rows:&[String])->Result<String,String>{
 let s=if rows.is_empty(){String::new()}else{rows.join("\n")+"\n"};
 digest(s.as_bytes())
}
fn body(n:usize,head:&str,ancestry:&str,challenge:&str)->Result<String,String>{
 if n==0||n>1024||![head,ancestry,challenge].iter().all(|s|hex(s)){return Err("CHECKPOINT_ARGUMENTS_HOLD".into());}
 Ok(format!("SAPPHON305CP|1|rows={n}|head={head}|prefix_sha256={ancestry}|challenge={challenge}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n"))
}
fn capture(h:&History,nonce:&str)->Result<String,String>{
 let b=body(h.rows.len(),&h.head,&prefix_hash(&h.rows)?,nonce)?;
 Ok(format!("{b}CHECKPOINT_SHA256|{}\n",digest(b.as_bytes())?))
}
struct Checkpoint{n:usize,head:String,prefix:String,nonce:String,sha:String}
fn checkpoint(path:&Path)->Result<Checkpoint,String>{
 let v=String::from_utf8(read(path,2048)?).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !v.ends_with('\n')||v.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into());}
 let x:Vec<&str>=v.lines().collect();let cols:Vec<&str>=x[0].split('|').collect();
 if cols.len()!=13||cols[0]!="SAPPHON305CP"||cols[1]!="1"||
 cols[6]!="custody=CALLER_RETAINED_UNVERIFIED"||cols[7]!="independent_authentication=UNVERIFIED"||
 cols[8]!="admission=DENY"||cols[9]!="winner=NONE"||cols[10]!="recovery_authorized=false"||
 cols[11]!="decision=HOLD"||cols[12]!="watermark=.dlw"{return Err("CHECKPOINT_SCHEMA_HOLD".into());}
 let n=cols[2].strip_prefix("rows=").ok_or("CHECKPOINT_N_HOLD")?.parse::<usize>().map_err(|_|"CHECKPOINT_N_HOLD")?;
 let head=cols[3].strip_prefix("head=").ok_or("CHECKPOINT_HEAD_HOLD")?;
 let prefix=cols[4].strip_prefix("prefix_sha256=").ok_or("CHECKPOINT_PREFIX_HOLD")?;
 let nonce=cols[5].strip_prefix("challenge=").ok_or("CHECKPOINT_NONCE_HOLD")?;
 let reconstructed=body(n,head,prefix,nonce)?;
 if reconstructed.trim_end_matches('\n')!=x[0]{return Err("CHECKPOINT_NONCANONICAL_HOLD".into());}
 let hash=x[1].strip_prefix("CHECKPOINT_SHA256|").ok_or("CHECKPOINT_DIGEST_HOLD")?;
 if !hex(hash)||hash!=digest(reconstructed.as_bytes())?{return Err("CHECKPOINT_DIGEST_MISMATCH_HOLD".into());}
 Ok(Checkpoint{n,head:head.into(),prefix:prefix.into(),nonce:nonce.into(),sha:hash.into()})
}
fn verify(cp:&Checkpoint,h:&History,challenge:&str)->Result<String,String>{
 if challenge!=cp.nonce{return Err("CHECKPOINT_CHALLENGE_REPLAY_OR_MISMATCH_HOLD".into());}
 if h.rows.len()<cp.n{return Err("ISSUANCE_ROLLBACK_BELOW_PINNED_HIGHWATER_HOLD".into());}
 let prefix=&h.rows[..cp.n];
 if prefix.last().and_then(|r|r.rsplit('|').next())!=Some(cp.head.as_str())||
 prefix_hash(prefix)?!=cp.prefix{return Err("ISSUANCE_ANCESTRY_SUBSTITUTION_HOLD".into());}
 let status=if h.rows.len()==cp.n{"EXACT_PINNED_ISSUANCE_HOLD"}else{"VALID_APPEND_ONLY_EXTENSION_HOLD"};
 Ok(format!("SAPPHON305|1|verification={status}|checkpoint_sha256={}|checkpoint_rows={}|tip_rows={}|checkpoint_head={}|tip_head={}|suffix_rows={}|challenge={}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
 cp.sha,cp.n,h.rows.len(),cp.head,h.head,h.rows.len()-cp.n,challenge))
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
  _=>Err("USAGE capture <rust304> <issuance-registry> <tip-anchor> <challenge64> stdout | verify <checkpoint> <rust304> <issuance-registry> <tip-anchor> <challenge64>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(digest(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn bad_nonce(){assert!(body(1,&"a".repeat(64),&"b".repeat(64),"invalid").is_err());}
 #[test]fn valid_no_authority(){assert!(body(1,&"a".repeat(64),&"b".repeat(64),&"c".repeat(64)).unwrap().contains("recovery_authorized=false"));}
 #[test]fn empty_prefix_digest(){assert_eq!(prefix_hash(&[]).unwrap(),"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");}
}
