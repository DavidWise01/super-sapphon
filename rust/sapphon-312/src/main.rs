//! SAPPHON-312 minority continuity. Caller-retained snapshot is NOT independent custody.
use std::{env,fs,io::Write,path::Path,process::{Command,Stdio,exit}};
fn valid(x:&str)->bool{x.len()==64&&x.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(data:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(data).map_err(|_|"SHA_INPUT_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !valid(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(path:&str)->Result<Vec<u8>,String>{
 let p=Path::new(path);let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>4096{return Err("FILE_TYPE_SIZE_HOLD".into());}
 fs::read(p).map_err(|_|"FILE_READ_HOLD".to_owned())
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{
 s.trim_end_matches('\n').split('|').find_map(|part|part.strip_prefix(&format!("{k}=")))
}
struct Obs{raw:String,kind:String,freeze:String,head:String,cp:String,tip:String}
fn assess(binary:&str,args:&[String])->Result<Obs,String>{
 if args.len()!=12{return Err("UPSTREAM_ARG_COUNT_HOLD".into());}
 let o=Command::new(binary).arg("assess").args(args).output().map_err(|_|"NATIVE311_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE311_REJECTED_HOLD".into());}
 let t=String::from_utf8(o.stdout).map_err(|_|"NATIVE311_UTF8_HOLD")?;
 if t.len()>4096||t.lines().count()!=1||!t.starts_with("SAPPHON311|1|")||
 !["|minority_retained=true|","|structural_majority_authority=NONE|","|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|t.contains(v)){return Err("NATIVE311_SECURITY_HOLD".into());}
 let get=|key:&str|field(&t,key).ok_or(format!("NATIVE311_{key}_MISSING_HOLD")).map(str::to_owned);
 let kind=get("classification")?;
 if !["THREE_FROZEN_REFERENCES_INTACT_HOLD","TWO_REWRITTEN_MATCH_ONE_FROZEN_MINORITY_HOLD","ONE_FROZEN_REFERENCE_SURVIVES_HOLD","ONE_REFERENCE_CHANGED_HOLD","ALL_FROZEN_REFERENCES_CHANGED_HOLD"].contains(&kind.as_str()){return Err("NATIVE311_CLASS_HOLD".into());}
 let freeze=get("frozen_manifest_sha256")?;let head=get("head_c")?;
 if !valid(&freeze)||!valid(&head){return Err("NATIVE311_DIGEST_HOLD".into());}
 let cp=sha(&read(&args[11])?)?;let tip=sha(&read(&args[10])?)?;
 Ok(Obs{raw:t,kind,freeze,head,cp,tip})
}
fn record(o:&Obs,freeze_bytes:&str)->Result<String,String>{
 let body=format!("SAPPHON312SNAP|1|class={}|freeze={}|freeze_bytes={freeze_bytes}|minority_head={}|minority_cp={}|minority_tip={}|obs_hash={}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",o.kind,o.freeze,o.head,o.cp,o.tip,sha(o.raw.as_bytes())?);
 Ok(format!("{body}SNAP_SHA256|{}\n",sha(body.as_bytes())?))
}
fn parse_canonical(p:&str)->Result<(String,String,String,String,String),String>{
 let s=String::from_utf8(read(p)?).map_err(|_|"SNAP_UTF8_HOLD")?;
 if s.lines().count()!=2||!s.ends_with('\n'){return Err("SNAP_LINES_HOLD".into());}
 let lines:Vec<_>=s.lines().collect();let f:Vec<_>=lines[0].split('|').collect();
 if f.len()!=18||f[0]!="SAPPHON312SNAP"||f[1]!="1"||
 f[9]!="custody=CALLER_RETAINED_UNVERIFIED"||f[10]!="independent_authentication=UNVERIFIED"||
 f[11]!="independent_witnesses=0"||f[12]!="quorum_authority=NONE"||
 f[13]!="admission=DENY"||f[14]!="winner=NONE"||
 f[15]!="recovery_authorized=false"||f[16]!="decision=HOLD"||f[17]!="watermark=.dlw"{
  return Err("SNAP_SCHEMA_HOLD".into());
 }
 let digest_line=lines[1].strip_prefix("SNAP_SHA256|").ok_or("SNAP_DIGEST_MISSING_HOLD")?;
 if !valid(digest_line)||sha(format!("{}\n",lines[0]).as_bytes())?!=digest_line{return Err("SNAP_DIGEST_MISMATCH_HOLD".into());}
 let get=|idx:usize,key:&str|->Result<String,String>{
  let v=f[idx].strip_prefix(&format!("{key}=")).ok_or("SNAP_FIELD_MISSING_HOLD")?;
  if !valid(v){return Err("SNAP_FIELD_FORMAT_HOLD".into());}Ok(v.into())
 };
 let cls=f[2].strip_prefix("class=").ok_or("SNAP_CLASS_HOLD")?;
 if !["THREE_FROZEN_REFERENCES_INTACT_HOLD","TWO_REWRITTEN_MATCH_ONE_FROZEN_MINORITY_HOLD","ONE_FROZEN_REFERENCE_SURVIVES_HOLD","ONE_REFERENCE_CHANGED_HOLD","ALL_FROZEN_REFERENCES_CHANGED_HOLD"].contains(&cls){return Err("SNAP_CLASS_INVALID_HOLD".into());}
 let freeze=get(3,"freeze")?;let bytes=get(4,"freeze_bytes")?;
 let head=get(5,"minority_head")?;let cp=get(6,"minority_cp")?;let tip=get(7,"minority_tip")?;
 let _=get(8,"obs_hash")?;
 Ok((freeze,bytes,head,cp,tip))
}
fn run(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("snapshot"),16)=>{
   if a[15]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   let obs=assess(&a[2],&a[3..15])?;
   Ok(record(&obs,&sha(&read(&a[5])?)?)?.trim_end().into())
  },
  (Some("compare"),16)=>{
   let (old_fr,old_file,old_head,old_cp,old_tip)=parse_canonical(&a[2])?;
   if sha(&read(&a[6])?)?!=old_file{return Err("RETAINED_FREEZE_MANIFEST_REPLACED_HOLD".into());}
   let obs=assess(&a[3],&a[4..16])?;
   if obs.freeze!=old_fr{return Err("FROZEN_MANIFEST_LINEAGE_CHANGED_HOLD".into());}
   let intact=old_head==obs.head&&old_cp==obs.cp&&old_tip==obs.tip;
   let class=if intact{"FROZEN_MINORITY_CONTINUES_HOLD"}else{"FROZEN_MINORITY_REPLACED_HOLD"};
   Ok(format!("SAPPHON312|1|classification={class}|observed_state={}|minority_head_unchanged={}|minority_checkpoint_unchanged={}|minority_tip_unchanged={}|frozen_manifest_sha256={}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
 obs.kind,old_head==obs.head,old_cp==obs.cp,old_tip==obs.tip,old_fr))
  },
  _=>Err("USAGE snapshot <311> <308> <307> <freeze> <A> <tipA> <cpA> <B> <tipB> <cpB> <C> <tipC> <cpC> stdout | compare <snapshot> <311> <308> <307> <freeze> <A> <tipA> <cpA> <B> <tipB> <cpB> <C> <tipC> <cpC>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn known_hash(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn digest_gate(){assert!(!valid("abc"));}
}
