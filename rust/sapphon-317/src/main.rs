//! SAPPHON-317: two-ledger historical prefix binding against caller-retained freeze.
//! All observations are source-owned; independent custody and recovery remain HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_OR_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{let q=format!("{k}=");s.trim().split('|').find_map(|v|v.strip_prefix(&q))}
struct History{rows:Vec<String>,head:String,prefix:String}
fn qualified(bin:&Path,dir:&Path,tip:&Path,ledger:&str,which:&str)->Result<History,String>{
 let path=dir.join(ledger);
 let before=read(&path,1048576)?;
 if before.is_empty()||!before.ends_with(b"\n"){return Err(format!("{which}_LEDGER_EMPTY_OR_TRUNCATED_HOLD"));}
 let check=|cmd:&str,extra:Option<&Path>|->Result<String,String>{
  let mut p=Command::new(bin);p.arg(cmd).arg(dir);if let Some(x)=extra{p.arg(x);}
  let o=p.output().map_err(|_|format!("{which}_NATIVE_UNAVAILABLE_HOLD"))?;
  if !o.status.success(){return Err(format!("{which}_NATIVE_{cmd}_REJECTED_HOLD"));}
  let txt=String::from_utf8(o.stdout).map_err(|_|format!("{which}_NATIVE_UTF8_HOLD"))?;
  if txt.lines().count()!=1||!txt.starts_with(&format!("SAPPHON{which}|1|"))||
   !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|txt.contains(x)){
    return Err(format!("{which}_NATIVE_UNTRUSTED_HOLD"));
  }
  Ok(txt)
 };
 let audit=check("audit",None)?;
 let back=check("readback",Some(tip))?;
 if field(&audit,"audit")!=Some("VALID_SOURCE_OWNED")||field(&back,"readback")!=Some("EXACT_SOURCE_OWNED"){
  return Err(format!("{which}_NATIVE_RESULT_UNTRUSTED_HOLD"));
 }
 if read(&path,1048576)?!=before{return Err(format!("{which}_LEDGER_CHANGED_DURING_CHECK_HOLD"));}
 let s=String::from_utf8(before).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let rows:Vec<String>=s.lines().map(str::to_owned).collect();
 let count=field(&audit,"rows").ok_or("NATIVE_COUNT_MISSING_HOLD")?;
 if count.parse::<usize>().ok()!=Some(rows.len())||rows.len()>1024||rows.is_empty(){return Err("NATIVE_ROW_COUNT_MISMATCH_HOLD".into());}
 let head=field(&audit,"head").ok_or("NATIVE_HEAD_MISSING_HOLD")?.to_owned();
 if !h64(&head)||rows.last().and_then(|r|r.rsplit('|').next())!=Some(head.as_str()){return Err("NATIVE_HEAD_MISMATCH_HOLD".into());}
 let prefix=sha(s.as_bytes())?;
 Ok(History{rows,head,prefix})
}
fn prefix(rows:&[String])->Result<String,String>{sha((rows.join("\n")+"\n").as_bytes())}
fn body(r:&History,c:&History,challenge:&str)->Result<String,String>{
 if !h64(challenge){return Err("CHALLENGE_FORMAT_HOLD".into());}
 Ok(format!("SAPPHON317FREEZE|1|rotation_rows={}|rotation_head={}|rotation_prefix={}|challenge_rows={}|challenge_head={}|challenge_prefix={}|challenge={challenge}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",
 r.rows.len(),r.head,r.prefix,c.rows.len(),c.head,c.prefix))
}
fn freeze(r:&History,c:&History,nonce:&str)->Result<String,String>{
 let b=body(r,c,nonce)?;
 Ok(format!("{b}FREEZE_SHA256|{}\n",sha(b.as_bytes())?))
}
struct Frozen{r_count:usize,c_count:usize,r_head:String,c_head:String,r_hash:String,c_hash:String,nonce:String,seal:String}
fn parse(p:&Path)->Result<Frozen,String>{
 let s=String::from_utf8(read(p,2048)?).map_err(|_|"FREEZE_UTF8_HOLD")?;
 if s.lines().count()!=2||!s.ends_with('\n'){return Err("FREEZE_LINES_HOLD".into());}
 let lines:Vec<_>=s.lines().collect();
 let f:Vec<_>=lines[0].split('|').collect();
 if f.len()!=18||f[0]!="SAPPHON317FREEZE"||f[1]!="1"||
 f[9]!="custody=CALLER_RETAINED_UNVERIFIED"||f[10]!="independent_authentication=UNVERIFIED"||
 f[11]!="independent_witnesses=0"||f[12]!="quorum_authority=NONE"||
 f[13]!="admission=DENY"||f[14]!="winner=NONE"||
 f[15]!="recovery_authorized=false"||f[16]!="decision=HOLD"||f[17]!="watermark=.dlw"{
  return Err("FREEZE_SCHEMA_HOLD".into());
 }
 let count=|i:usize,k:&str|->Result<usize,String>{
  let v=f[i].strip_prefix(&format!("{k}=")).ok_or("FREEZE_COUNT_FIELD_HOLD")?;
  let n=v.parse::<usize>().map_err(|_|"FREEZE_COUNT_FORMAT_HOLD")?;
  if n==0||n>1024||v!=n.to_string(){return Err("FREEZE_COUNT_BOUND_HOLD".into());}Ok(n)
 };
 let hash=|i:usize,k:&str|->Result<String,String>{
  let v=f[i].strip_prefix(&format!("{k}=")).ok_or("FREEZE_HASH_FIELD_HOLD")?;
  if !h64(v){return Err("FREEZE_HASH_FORMAT_HOLD".into());}Ok(v.into())
 };
 let r_count=count(2,"rotation_rows")?;
 let r_head=hash(3,"rotation_head")?;let r_hash=hash(4,"rotation_prefix")?;
 let c_count=count(5,"challenge_rows")?;
 let c_head=hash(6,"challenge_head")?;let c_hash=hash(7,"challenge_prefix")?;
 let nonce=hash(8,"challenge")?;
 let seal=lines[1].strip_prefix("FREEZE_SHA256|").ok_or("FREEZE_SEAL_HOLD")?;
 if !h64(seal)||sha(format!("{}\n",lines[0]).as_bytes())?!=seal{return Err("FREEZE_DIGEST_MISMATCH_HOLD".into());}
 Ok(Frozen{r_count,c_count,r_head,c_head,r_hash,c_hash,nonce,seal:seal.into()})
}
fn compare(f:&Frozen,r:&History,c:&History,nonce:&str)->Result<String,String>{
 if f.nonce!=nonce{return Err("CHALLENGE_MISMATCH_HOLD".into());}
 if r.rows.len()<f.r_count||c.rows.len()<f.c_count{return Err("ROLLBACK_BELOW_DUAL_HIGHWATER_HOLD".into());}
 if r.rows[f.r_count-1].rsplit('|').next()!=Some(f.r_head.as_str())||
    c.rows[f.c_count-1].rsplit('|').next()!=Some(f.c_head.as_str())||
    prefix(&r.rows[..f.r_count])?!=f.r_hash||prefix(&c.rows[..f.c_count])?!=f.c_hash{
   return Err("CROSS_LEDGER_ANCESTRY_SUBSTITUTION_HOLD".into());
 }
 let label=if r.rows.len()==f.r_count&&c.rows.len()==f.c_count{"EXACT_DUAL_HIGHWATER_HOLD"}else{"DUAL_APPEND_ONLY_EXTENSION_HOLD"};
 Ok(format!("SAPPHON317|1|verification={label}|retained_freeze_sha256={}|rotation_rows_initial={}|rotation_rows_current={}|challenge_rows_initial={}|challenge_rows_current={}|rotation_head_initial={}|rotation_head_current={}|challenge_head_initial={}|challenge_head_current={}|challenge={nonce}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",f.seal,f.r_count,r.rows.len(),f.c_count,c.rows.len(),f.r_head,r.head,f.c_head,c.head))
}
fn run(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("capture"),10)=>{
   if a[9]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   let r=qualified(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),"enrollment-rotations.log","315")?;
   let c=qualified(Path::new(&a[5]),Path::new(&a[6]),Path::new(&a[7]),"signed-generations.log","316")?;
   // Challenge supplied as a separate explicit argument in v1, see CLI arity.
   freeze(&r,&c,&a[8]).map(|x|x.trim_end().into())
  },
  (Some("verify"),10)=>{
   let f=parse(Path::new(&a[2]))?;
   let r=qualified(Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),"enrollment-rotations.log","315")?;
   let c=qualified(Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),"signed-generations.log","316")?;
   compare(&f,&r,&c,&a[9])
  },
  _=>Err("USAGE capture <rust315> <rotation_registry> <rotation_anchor> <rust316> <challenge_registry> <challenge_anchor> <nonce64> stdout | verify <frozen> <rust315> <rotation_registry> <rotation_anchor> <rust316> <challenge_registry> <challenge_anchor> <nonce64>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests {
 use super::*;
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn nonce(){assert!(!h64("bad"));assert!(h64(&"a".repeat(64)));}
}
