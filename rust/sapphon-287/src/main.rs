//! SAPPHON-287 deterministic manifest generator and cross-session readback.
//! State is never mutated. Captured stdout may be retained outside source state.
//! Source-owned evidence is not an independently authenticated witness.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
const NAMES:[&str;4]=["transaction.intent","transaction.attempt","transaction.ack","key-ledger.log"];
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_SPAWN")?;
 p.stdin.take().ok_or("HASH_STDIN")?.write_all(bytes).map_err(|_|"HASH_WRITE")?;
 let o=p.wait_with_output().map_err(|_|"HASH_WAIT")?;
 if !o.status.success(){return Err("HASH_EXIT".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"HASH_OUTPUT")?;
 let x=s.split_whitespace().next().ok_or("HASH_EMPTY")?;
 if !hex64(x){return Err("HASH_FORMAT".into());}Ok(x.into())
}
fn ascii_label(s:&str)->bool{!s.is_empty()&&s.len()<=40&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn guarded_read(dir:&Path,name:&str,max:u64)->Result<Option<Vec<u8>>,String>{
 let path=dir.join(name);
 let m=match fs::symlink_metadata(&path){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(_)=>return Err(format!("METADATA:{name}"))};
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err(format!("TYPE_OR_SIZE:{name}"));}
 let mut b=vec![];File::open(&path).map_err(|_|format!("OPEN:{name}"))?.take(max+1).read_to_end(&mut b).map_err(|_|format!("READ:{name}"))?;
 if b.len() as u64>max||b.last()!=Some(&b'\n'){return Err(format!("TRUNCATED:{name}"));}
 Ok(Some(b))
}
fn audit(dir:&Path,b285:&Path,b283:&Path)->Result<(String,i32),String>{
 let o=Command::new(b285).arg("audit").arg(dir).arg(b283).output().map_err(|_|"AUDITOR_UNAVAILABLE")?;
 let code=o.status.code().ok_or("AUDITOR_TERMINATED_BY_SIGNAL")?;
 if code!=0&&code!=2{return Err("AUDITOR_EXIT_UNEXPECTED".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"AUDITOR_ENCODING")?;
 if s.len()>4096||s.lines().count()!=1||!s.starts_with("SAPPHON285|1|"){return Err("AUDITOR_SCHEMA".into());}
 if !s.contains("|quarantine=HOLD|")||!s.contains("|recovery_authorized=false|")||!s.contains("|independent_admission=DENY|"){return Err("AUDITOR_HOLD_MISSING".into());}
 if (code==2)!=s.contains("|class=INDETERMINATE|"){return Err("AUDITOR_CLASS_EXIT_MISMATCH".into());}
 Ok((s,code))
}
fn manifest(label:&str,dir:&Path,b285:&Path,b283:&Path)->Result<String,String>{
 if !ascii_label(label){return Err("LABEL_INVALID".into());}
 if !dir.is_dir(){return Err("SNAPSHOT_MISSING".into());}
 let (audit_body,code)=audit(dir,b285,b283)?;
 let mut lines=vec![format!("SAPPHON287|1|label={label}|audit_exit={code}|decision=HOLD|recovery_authorized=false|independent_authentication=UNVERIFIED|watermark=.dlw")];
 for name in NAMES{
  let (size,hash)=match guarded_read(dir,name,65536)?{Some(bytes)=>(bytes.len().to_string(),sha(&bytes)?),None=>("0".into(),"ABSENT".into())};
  lines.push(format!("FILE|{name}|{size}|{hash}"));
 }
 lines.push(format!("AUDIT_SHA256|{}",sha(audit_body.as_bytes())?));
 // Embed the original native audit bytes with no rewrite or missing-value coercion.
 lines.push(audit_body.trim_end_matches('\n').into());
 let body=lines.join("\n")+"\n";
 let root=sha(body.as_bytes())?;
 Ok(format!("{body}BUNDLE_SHA256|{root}\n"))
}
fn validate_bundle(s:&str)->Result<(&str,&str),String>{
 if s.len()>16384||!s.ends_with('\n'){return Err("BUNDLE_TRUNCATED_OR_BOUND".into());}
 let rows:Vec<_>=s.lines().collect();
 if rows.len()!=8||!rows[0].starts_with("SAPPHON287|1|")||!rows[1..5].iter().zip(NAMES).all(|(r,n)|r.starts_with(&format!("FILE|{n}|")))||!rows[5].starts_with("AUDIT_SHA256|")||!rows[6].starts_with("SAPPHON285|1|")||!rows[7].starts_with("BUNDLE_SHA256|"){return Err("BUNDLE_SCHEMA".into());}
 let supplied=rows[7].strip_prefix("BUNDLE_SHA256|").unwrap();
 if !hex64(supplied){return Err("BUNDLE_HASH_SCHEMA".into());}
 let prefix=rows[..7].join("\n")+"\n";
 if sha(prefix.as_bytes())?!=supplied{return Err("BUNDLE_SHA256_MISMATCH".into());}
 if sha(format!("{}\n",rows[6]).as_bytes())?!=rows[5].trim_start_matches("AUDIT_SHA256|"){return Err("BUNDLE_AUDIT_HASH_MISMATCH".into());}
 Ok((rows[0],supplied))
}
fn stored(path:&Path)->Result<String,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"BUNDLE_MISSING")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>16384{return Err("BUNDLE_TYPE_OR_SIZE".into());}
 let mut s=String::new();File::open(path).map_err(|_|"BUNDLE_OPEN")?.take(16385).read_to_string(&mut s).map_err(|_|"BUNDLE_READ")?;
 validate_bundle(&s)?;Ok(s)
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("capture"),7)=>{
   let s=manifest(&a[2],Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]))?;
   // a[6] is an explicit 'stdout' sentinel: never write into state.
   if a[6]!="stdout"{return Err("CAPTURE_STDOUT_ONLY".into());}
   Ok(s.trim_end_matches('\n').into())
  },
  (Some("verify"),7)=>{
   let old=stored(Path::new(&a[2]))?;
   let fresh=manifest(&a[3],Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]))?;
   if old!=fresh{return Err("READBACK_DIVERGENCE_HOLD".into());}
   Ok(format!("SAPPHON287|1|readback=EXACT|bundle_sha256={}|decision=HOLD|recovery_authorized=false|independent_authentication=UNVERIFIED|watermark=.dlw",validate_bundle(&old)?.1))
  },
  (Some("compare"),4)=>{
   let x=stored(Path::new(&a[2]))?;let y=stored(Path::new(&a[3]))?;
   let d1=validate_bundle(&x)?.1;let d2=validate_bundle(&y)?.1;
   Ok(format!("SAPPHON287|1|comparison={}|bundle_a_sha256={d1}|bundle_b_sha256={d2}|both_retained=true|decision=HOLD|recovery_authorized=false|independent_authentication=UNVERIFIED|winner=NONE|watermark=.dlw",if x==y{"EXACT_SOURCE_OWNED"}else{"DIVERGENT_RETAIN_BOTH"}))
  },
  _=>Err("USAGE capture <label> <state_dir> <rust285> <rust283> stdout | verify <manifest> <label> <state_dir> <rust285> <rust283> | compare <bundle_a> <bundle_b>".into())
 }
}
fn main(){let a:Vec<String>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn hashing(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn labels(){assert!(ascii_label("slot-A_1"));assert!(!ascii_label("../path"));assert!(!ascii_label(""));}
 #[test]fn corrupted_schema_rejected(){assert!(validate_bundle("SAPPHON287|1|\n").is_err());}
 #[test]fn command_requires_explicit_capture_sentinel(){let a=vec!["bin".into(),"capture".into()];assert!(operate(&a).is_err());}
}
