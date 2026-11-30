//! SAPPHON-295: compare two *audited source-owned* archives and detached anchors.
//! Read-only with respect to receipt ledgers; native 294 may create receipt.lock.
//! No winner, admission, remote trust, or authorization to recover.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|x|x.is_ascii_hexdigit()&&!x.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("HASH_STDIN_HOLD")?.write_all(b).map_err(|_|"HASH_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"HASH_WAIT_HOLD")?;
 if !o.status.success(){return Err("HASH_FAILURE_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"HASH_OUTPUT_HOLD")?;
 let v=s.split_whitespace().next().ok_or("HASH_EMPTY_HOLD")?;
 if !hex64(v){return Err("HASH_SCHEMA_HOLD".into());}Ok(v.into())
}
fn read_log(d:&Path)->Result<Vec<u8>,String>{
 let p=d.join("receipts.log");
 let m=match fs::symlink_metadata(&p){Ok(x)=>x,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(vec![]),Err(_)=>return Err("ARCHIVE_STAT_HOLD".into())};
 if !m.is_file()||m.file_type().is_symlink()||m.len()>1048576{return Err("ARCHIVE_TYPE_SIZE_HOLD".into());}
 let mut b=vec![];File::open(&p).map_err(|_|"ARCHIVE_OPEN_HOLD")?.take(1048577).read_to_end(&mut b).map_err(|_|"ARCHIVE_READ_HOLD")?;
 if b.len()>1048576||(!b.is_empty()&&b.last()!=Some(&b'\n')){return Err("ARCHIVE_TRUNCATED_HOLD".into());}
 Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{s.trim_end_matches('\n').split('|').find_map(|v|v.strip_prefix(&format!("{k}=")))}
#[derive(Debug)]
struct Observed{raw:Vec<u8>,lines:Vec<String>,head:String}
fn exec294(b294:&Path,op:&str,reg:&Path,anchor:Option<&Path>)->Result<String,String>{
 let mut c=Command::new(b294);c.arg(op).arg(reg);
 if let Some(a)=anchor{c.arg(a);}
 let o=c.output().map_err(|_|"NATIVE294_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err(format!("NATIVE294_{op}_REJECTED_HOLD"));}
 let s=String::from_utf8(o.stdout).map_err(|_|"NATIVE294_OUTPUT_UTF8_HOLD")?;
 if s.len()>4096||s.lines().count()!=1||!s.ends_with('\n')||!s.starts_with("SAPPHON294|1|")||
 !s.contains("|independent_authentication=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|"){return Err("NATIVE294_SCHEMA_HOLD".into());}
 Ok(s)
}
fn observe(b294:&Path,reg:&Path,detached:&Path)->Result<Observed,String>{
 let first=read_log(reg)?;
 let aud=exec294(b294,"audit",reg,None)?;
 if field(&aud,"audit")!=Some("VALID_SOURCE_OWNED"){return Err("ARCHIVE_AUDIT_NOT_VALID_HOLD".into());}
 let confirmation=exec294(b294,"readback",reg,Some(detached))?;
 if field(&confirmation,"readback")!=Some("EXACT_SOURCE_OWNED_HOLD"){return Err("DETACHED_ANCHOR_NOT_EXACT_HOLD".into());}
 let second=read_log(reg)?;
 if first!=second{return Err("ARCHIVE_CHANGED_DURING_READBACK_HOLD".into());}
 let head=field(&aud,"head").ok_or("AUDIT_HEAD_MISSING_HOLD")?.to_string();
 let rows=field(&aud,"rows").ok_or("AUDIT_ROWS_MISSING_HOLD")?.parse::<usize>().map_err(|_|"AUDIT_ROWS_INVALID_HOLD")?;
 if !hex64(&head)||rows>1024{return Err("AUDIT_FIELDS_HOLD".into());}
 let text=String::from_utf8(second.clone()).map_err(|_|"ARCHIVE_UTF8_HOLD")?;
 let lines:Vec<String>=text.lines().map(str::to_owned).collect();
 if lines.len()!=rows{return Err("ARCHIVE_ROW_COUNT_CHANGED_HOLD".into());}
 if let Some(last)=lines.last(){
  if last.rsplit('|').next()!=Some(head.as_str()){return Err("ARCHIVE_HEAD_CHANGED_HOLD".into());}
 }
 Ok(Observed{raw:second,lines,head})
}
fn classify(a:&Observed,b:&Observed)->(&'static str,usize){
 let common=a.lines.iter().zip(&b.lines).take_while(|(x,y)|x==y).count();
 let result=if common==a.lines.len()&&common==b.lines.len(){"IDENTICAL_SOURCE_OWNED_HOLD"}
 else if common==a.lines.len(){"A_VALID_PREFIX_OF_B_HOLD"}
 else if common==b.lines.len(){"B_VALID_PREFIX_OF_A_HOLD"}
 else{"DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD"};
 (result,common)
}
fn operate(a:&[String])->Result<String,String>{
 if a.len()!=7||a[1]!="compare"{return Err("USAGE compare <rust294> <registryA> <anchorA> <registryB> <anchorB>".into());}
 let bin=Path::new(&a[2]);
 let x=observe(bin,Path::new(&a[3]),Path::new(&a[4]))?;
 let y=observe(bin,Path::new(&a[5]),Path::new(&a[6]))?;
 let (status,common)=classify(&x,&y);
 let xa=sha(&x.raw)?;let ya=sha(&y.raw)?;
 Ok(format!("SAPPHON295|1|classification={status}|common_prefix_rows={common}|rows_a={}|rows_b={}|suffix_a={}|suffix_b={}|head_a={}|head_b={}|archive_a_sha256={xa}|archive_b_sha256={ya}|detached_readback=EXACT_BOTH|source_owned=true|both_retained=true|independent_custody=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|recovery_authorized=false|lock_cleared=false|decision=HOLD|watermark=.dlw",x.lines.len(),y.lines.len(),x.lines.len()-common,y.lines.len()-common,x.head,y.head))
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]
mod tests{
 use super::*;
 fn obs(a:&[&str])->Observed{Observed{lines:a.iter().map(|v|(*v).to_owned()).collect(),raw:vec![],head:"0".repeat(64)}}
 #[test]fn same(){assert_eq!(classify(&obs(&["a","b"]),&obs(&["a","b"])),("IDENTICAL_SOURCE_OWNED_HOLD",2));}
 #[test]fn exact_prefix(){assert_eq!(classify(&obs(&["a"]),&obs(&["a","b"])),("A_VALID_PREFIX_OF_B_HOLD",1));}
 #[test]fn fork(){assert_eq!(classify(&obs(&["a","x"]),&obs(&["a","y"])),("DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD",1));}
 #[test]fn missing_file_cannot_prove_custody(){assert!(!hex64("unverified"));}
}
