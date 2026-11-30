//! SAPPHON-296 — read-only source-owned checkpoints and suffix inclusion proofs.
//! The SAPPHON-294 audit and detached anchor are required on each observation.
//! No independently authenticated custodian, consensus, or recovery authority.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("HASH_STDIN")?.write_all(bytes).map_err(|_|"HASH_WRITE")?;
 let o=p.wait_with_output().map_err(|_|"HASH_WAIT")?;
 if !o.status.success(){return Err("HASH_FAILED".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"HASH_UTF8")?;
 let x=s.split_whitespace().next().ok_or("HASH_EMPTY")?;
 if !hex64(x){return Err("HASH_FORMAT".into());}Ok(x.to_owned())
}
fn bytes(path:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(max+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>max{return Err("FILE_CHANGED_HOLD".into());}Ok(b)
}
fn audited(bin:&Path,op:&str,dir:&Path,anchor:Option<&Path>)->Result<String,String>{
 let mut c=Command::new(bin);c.arg(op).arg(dir);
 if let Some(a)=anchor{c.arg(a);}
 let out=c.output().map_err(|_|"NATIVE294_MISSING_HOLD")?;
 if !out.status.success(){return Err(format!("NATIVE294_{op}_REJECTED_HOLD"));}
 let s=String::from_utf8(out.stdout).map_err(|_|"NATIVE294_OUTPUT_UTF8_HOLD")?;
 if s.len()>2048||s.lines().count()!=1||!s.starts_with("SAPPHON294|1|")||
 !s.contains("|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|"){return Err("NATIVE294_UNSAFE_OUTPUT_HOLD".into());}
 Ok(s)
}
fn attr<'a>(s:&'a str,key:&str)->Option<&'a str>{
 let needle=format!("{key}=");
 s.trim().split('|').find_map(|p|p.strip_prefix(&needle))
}
struct History{rows:Vec<String>,head:String}
fn history(bin:&Path,dir:&Path,anchor:&Path)->Result<History,String>{
 let log=dir.join("receipts.log");
 let before=bytes(&log,1048576)?;
 if !before.ends_with(b"\n"){return Err("ARCHIVE_TRUNCATED_HOLD".into());}
 let audit=audited(bin,"audit",dir,None)?;
 if attr(&audit,"audit")!=Some("VALID_SOURCE_OWNED"){return Err("ARCHIVE_AUDIT_FAILED_HOLD".into());}
 let readback=audited(bin,"readback",dir,Some(anchor))?;
 if attr(&readback,"readback")!=Some("EXACT_SOURCE_OWNED_HOLD"){return Err("ARCHIVE_READBACK_INVALID_HOLD".into());}
 let after=bytes(&log,1048576)?;
 if before!=after{return Err("ARCHIVE_CHANGED_DURING_AUDIT_HOLD".into());}
 let s=String::from_utf8(after).map_err(|_|"ARCHIVE_NONUTF8_HOLD")?;
 let rows:Vec<String>=s.lines().map(str::to_owned).collect();
 let count=attr(&audit,"rows").ok_or("AUDIT_ROWS_MISSING_HOLD")?.parse::<usize>().map_err(|_|"AUDIT_ROWS_FORMAT_HOLD")?;
 let head=attr(&audit,"head").ok_or("AUDIT_HEAD_MISSING_HOLD")?.to_owned();
 if count!=rows.len()||count==0||count>1024||!hex64(&head){return Err("ARCHIVE_AUDIT_MISMATCH_HOLD".into());}
 if rows.last().and_then(|x|x.rsplit('|').next())!=Some(head.as_str()){return Err("ARCHIVE_HIGHWATER_CHANGED_HOLD".into());}
 Ok(History{rows,head})
}
fn checkpoint_body(h:&History,nonce:&str)->Result<String,String>{
 if !hex64(nonce){return Err("CHECKPOINT_NONCE_HOLD".into());}
 let count=h.rows.len();
 let prefix_hash=hash((h.rows.join("\n")+"\n").as_bytes())?;
 Ok(format!("SAPPHON296CP|1|rows={count}|head={}|prefix_sha256={prefix_hash}|challenge={nonce}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",h.head))
}
fn sealed(body:&str,tag:&str)->Result<String,String>{Ok(format!("{body}{tag}|{}\n",hash(body.as_bytes())?))}
struct Checkpoint{rows:usize,head:String,prefix:String,challenge:String,digest:String}
fn checkpoint(path:&Path)->Result<Checkpoint,String>{
 let text=String::from_utf8(bytes(path,2048)?).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 let ls:Vec<_>=text.lines().collect();
 if ls.len()!=2||!text.ends_with('\n'){return Err("CHECKPOINT_LINES_HOLD".into());}
 let f:Vec<_>=ls[0].split('|').collect();
 if f.len()!=11||f[0]!="SAPPHON296CP"||f[1]!="1"||
 f[6]!="custody=SOURCE_OWNED"||f[7]!="independent_authentication=UNVERIFIED"||
 f[8]!="recovery_authorized=false"||f[9]!="decision=HOLD"||f[10]!="watermark=.dlw"{return Err("CHECKPOINT_SCHEMA_HOLD".into());}
 let rows=f[2].strip_prefix("rows=").ok_or("CHECKPOINT_ROWS_HOLD")?.parse::<usize>().map_err(|_|"CHECKPOINT_ROWS_HOLD")?;
 let head=f[3].strip_prefix("head=").ok_or("CHECKPOINT_HEAD_HOLD")?;
 let prefix=f[4].strip_prefix("prefix_sha256=").ok_or("CHECKPOINT_PREFIX_HOLD")?;
 let challenge=f[5].strip_prefix("challenge=").ok_or("CHECKPOINT_CHALLENGE_HOLD")?;
 if rows==0||rows>1024||![head,prefix,challenge].iter().all(|x|hex64(x)){return Err("CHECKPOINT_FIELD_FORMAT_HOLD".into());}
 let digest=ls[1].strip_prefix("CHECKPOINT_SHA256|").ok_or("CHECKPOINT_DIGEST_HOLD")?;
 if !hex64(digest)||hash(format!("{}\n",ls[0]).as_bytes())?!=digest{return Err("CHECKPOINT_DIGEST_MISMATCH_HOLD".into());}
 Ok(Checkpoint{rows,head:head.into(),prefix:prefix.into(),challenge:challenge.into(),digest:digest.into()})
}
fn proof(cp:&Checkpoint,history:&History,nonce:&str)->Result<String,String>{
 if !hex64(nonce)||nonce==cp.challenge{return Err("CHALLENGE_REUSE_OR_FORMAT_HOLD".into());}
 if history.rows.len()<cp.rows{return Err("ARCHIVE_ROLLBACK_BELOW_CHECKPOINT_HOLD".into());}
 let prefix=&history.rows[..cp.rows];
 let observed_head=prefix.last().and_then(|r|r.rsplit('|').next()).ok_or("ANCESTOR_HEAD_MISSING_HOLD")?;
 if observed_head!=cp.head||hash((prefix.join("\n")+"\n").as_bytes())?!=cp.prefix{return Err("SUBSTITUTED_ANCESTRY_HOLD".into());}
 let suffix=&history.rows[cp.rows..];
 let suffix_bytes=if suffix.is_empty(){String::new()}else{suffix.join("\n")+"\n"};
 let suffix_hash=hash(suffix_bytes.as_bytes())?;
 let body=format!("SAPPHON296PROOF|1|checkpoint_sha256={}|checkpoint_rows={}|checkpoint_head={}|tip_rows={}|tip_head={}|suffix_rows={}|suffix_sha256={suffix_hash}|challenge={nonce}|proof=SOURCE_OWNED_INCLUSION|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",cp.digest,cp.rows,cp.head,history.rows.len(),history.head,suffix.len());
 sealed(&body,"PROOF_SHA256")
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("checkpoint"),7)=>{
   if a[6]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   let h=history(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]))?;
   Ok(sealed(&checkpoint_body(&h,&a[5])?,"CHECKPOINT_SHA256")?.trim_end_matches('\n').to_owned())
  },
  (Some("prove"),8)=>{
   if a[7]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   let cp=checkpoint(Path::new(&a[2]))?;
   let h=history(Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]))?;
   Ok(proof(&cp,&h,&a[6])?.trim_end_matches('\n').to_owned())
  },
  (Some("verify"),8)=>{
   let cp=checkpoint(Path::new(&a[3]))?;
   let h=history(Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]))?;
   let expected=proof(&cp,&h,&a[7])?;
   if bytes(Path::new(&a[2]),4096)?!=expected.as_bytes(){return Err("PROOF_SUBSTITUTION_OR_REPLAY_HOLD".into());}
   Ok(format!("SAPPHON296|1|verification=EXACT_SOURCE_OWNED_INCLUSION|checkpoint_sha256={}|tip_head={}|included_suffix_rows={}|challenge={}|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",cp.digest,h.head,h.rows.len()-cp.rows,&a[7]))
  },
  _=>Err("USAGE checkpoint <rust294> <registry> <detached_anchor> <nonce64> stdout | prove <checkpoint> <rust294> <registry> <detached_anchor> <new_nonce64> stdout | verify <proof> <checkpoint> <rust294> <registry> <detached_anchor> <new_nonce64>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn hash_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn checkpoint_nonce_required(){let h=History{rows:vec!["x".into()],head:"a".repeat(64)};assert!(checkpoint_body(&h,"x").is_err());}
 #[test]fn source_owned_only(){let h=History{rows:vec!["x".into()],head:"a".repeat(64)};assert!(checkpoint_body(&h,&"b".repeat(64)).unwrap().contains("independent_authentication=UNVERIFIED"));}
 #[test]fn replay_rejected(){let cp=Checkpoint{rows:1,head:"a".repeat(64),prefix:"b".repeat(64),challenge:"c".repeat(64),digest:"d".repeat(64)};let h=History{rows:vec!["x".into()],head:"a".repeat(64)};assert!(proof(&cp,&h,&"c".repeat(64)).is_err());}
}
