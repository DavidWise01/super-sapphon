//! SAPPHON-286: compare independent *slots*, not independently authenticated custodians.
//! Read-only. Never elects a winner, acknowledges a transaction, or clears HOLD.
use std::{collections::{BTreeMap,BTreeSet},env,path::Path,process::{Command,exit}};
const FIELDS:[&str;6]=["class","reason","intent_sha256","attempt_sha256","ack_sha256","observed_head"];
const CLASSES:[&str;6]=["PREPARED","NO_ROW","MATCHED_ROW","CONFLICT","ACK_CONFIRMED","INDETERMINATE"];
#[derive(Debug,Clone)]
struct Evidence{label:String,fields:BTreeMap<String,String>,exit:i32}
fn valid_hex(x:&str)->bool{x.len()==64&&x.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn safe(x:&str)->bool{!x.is_empty()&&x.len()<256&&x.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-.:".contains(&b))}
fn parse(label:&str,stdout:&[u8],exit_code:i32)->Result<Evidence,String>{
 let s=std::str::from_utf8(stdout).map_err(|_|"AUDITOR_NOT_UTF8")?;
 if s.len()>4096||s.lines().count()!=1{return Err("AUDITOR_OUTPUT_BOUND".into());}
 let line=s.trim_end_matches('\n');
 let mut fields:BTreeMap<String,String>=BTreeMap::new();
 let mut sections=line.split('|');
 if sections.next()!=Some("SAPPHON285")||sections.next()!=Some("1"){return Err("AUDITOR_SCHEMA".into());}
 for item in sections{
  let (key,value)=item.split_once('=').ok_or("AUDITOR_FIELD")?;
  if !safe(key)||!safe(value)||fields.insert(key.into(),value.into()).is_some(){return Err("AUDITOR_DUPLICATE_OR_UNSAFE_FIELD".into());}
 }
 for f in FIELDS{if !fields.contains_key(f){return Err("AUDITOR_REQUIRED_FIELD".into());}}
 if !CLASSES.contains(&fields["class"].as_str()){return Err("AUDITOR_UNKNOWN_CLASS".into());}
 for h in ["intent_sha256","attempt_sha256","ack_sha256","observed_head"]{
  let v=&fields[h];if v!="ABSENT"&&v!="NONE"&&!valid_hex(v){return Err("AUDITOR_HASH_FORMAT".into());}
 }
 for (k,v) in [("quarantine","HOLD"),("recovery_authorized","false"),("lock_cleared","false"),
  ("independent_witnesses","0"),("independent_admission","DENY"),("winner","NONE"),("watermark",".dlw")]{
  if fields.get(k).map(String::as_str)!=Some(v){return Err(format!("AUDITOR_SAFETY_FIELD:{k}"));}
 }
 if (exit_code==0)==(fields["class"]=="INDETERMINATE"){return Err("AUDITOR_EXIT_CLASS_INCONSISTENT".into());}
 if exit_code!=0&&exit_code!=2{return Err("AUDITOR_EXIT_UNEXPECTED".into());}
 Ok(Evidence{label:label.into(),fields,exit:exit_code})
}
fn observed<'a>(e:&'a Evidence,key:&str)->&'a str{e.fields.get(key).map(String::as_str).unwrap_or("MISSING")}
fn evaluate(items:&[Evidence])->(&'static str,Vec<&'static str>){
 let distinct=|k:&str|items.iter().map(|e|observed(e,k)).collect::<BTreeSet<_>>().len();
 let mut reasons=vec![];
 if items.iter().any(|e|observed(e,"class")=="INDETERMINATE"){reasons.push("UNREADABLE_EVIDENCE");}
 if distinct("intent_sha256")>1{reasons.push("INTENT_DIVERGENCE");}
 if distinct("attempt_sha256")>1{reasons.push("ATTEMPT_DIVERGENCE");}
 if distinct("ack_sha256")>1{reasons.push("ACK_DIVERGENCE");}
 if distinct("observed_head")>1{reasons.push("HIGHWATER_DIVERGENCE");}
 if distinct("class")>1{reasons.push("CLASS_DIVERGENCE");}
 if items.iter().any(|e|observed(e,"class")=="CONFLICT"){reasons.push("CONFLICTING_SUCCESSOR");}
 let status=if reasons.is_empty(){"SOURCE_OWNED_AGREEMENT"}else{"CONTRADICTORY_EVIDENCE"};
 (status,reasons)
}
fn operate(args:&[String])->Result<String,String>{
 if args.len()<6||args.len()>7||args[1]!="compare"{return Err("USAGE compare <rust285> <rust283> <snapshotA> <snapshotB> [snapshotC]".into());}
 let b285=Path::new(&args[2]);let b283=Path::new(&args[3]);
 let mut items=vec![];
 for (index,dir) in args[4..].iter().enumerate(){
  let path=Path::new(dir);
  if !path.is_dir(){return Err(format!("SNAPSHOT_DIRECTORY_ABSENT:{}",index+1));}
  let output=Command::new(b285).arg("audit").arg(path).arg(b283).output().map_err(|_|"NATIVE285_UNAVAILABLE")?;
  let exit_code=output.status.code().ok_or("AUDITOR_SIGNALLED")?;
  let label=format!("SLOT{}",index+1);
  items.push(parse(&label,&output.stdout,exit_code).map_err(|e|format!("{label}:{e}"))?);
 }
 let (classification,reasons)=evaluate(&items);
 let mut lines=vec![format!("SAPPHON286|1|classification={classification}|observations={}|reason={}|quarantine=HOLD|recovery_authorized=false|lock_cleared=false|independent_authentication=UNVERIFIED|independent_witnesses=0|independent_admission=DENY|winner=NONE|watermark=.dlw",items.len(),if reasons.is_empty(){"NONE".into()}else{reasons.join(",")})];
 for e in items{
  lines.push(format!("{}|class={}|intent_sha256={}|attempt_sha256={}|ack_sha256={}|observed_head={}|source_owned=true|audit_exit={}",e.label,observed(&e,"class"),observed(&e,"intent_sha256"),observed(&e,"attempt_sha256"),observed(&e,"ack_sha256"),observed(&e,"observed_head"),e.exit));
 }
 Ok(lines.join("\n"))
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2);}}}
#[cfg(test)]
mod tests{
 use super::*;
 fn example(class:&str,head:&str)->Evidence{
  Evidence{label:"SLOT1".into(),fields:[("class".into(),class.into()),("intent_sha256".into(),"a".repeat(64)),("attempt_sha256".into(),"b".repeat(64)),("ack_sha256".into(),"ABSENT".into()),("observed_head".into(),head.into())].into_iter().collect(),exit:0}
 }
 #[test]fn same_source_is_not_external_custody(){let a=example("MATCHED_ROW",&"c".repeat(64));assert_eq!(evaluate(&[a.clone(),a]).0,"SOURCE_OWNED_AGREEMENT");}
 #[test]fn fork_difference_persists(){let a=example("MATCHED_ROW",&"c".repeat(64));let b=example("CONFLICT",&"d".repeat(64));let (_,reasons)=evaluate(&[a,b]);assert!(reasons.contains(&"HIGHWATER_DIVERGENCE"));assert!(reasons.contains(&"CONFLICTING_SUCCESSOR"));}
 #[test]fn reject_missing_security_fields(){assert!(parse("SLOT1",b"SAPPHON285|1|class=NO_ROW\n",0).is_err());}
 #[test]fn reject_duplicate_field(){assert!(parse("SLOT1",b"SAPPHON285|1|class=NO_ROW|class=NO_ROW\n",0).is_err());}
 #[test]fn reject_unknown_auditor_exit(){assert!(parse("SLOT1",b"SAPPHON285|1|class=NO_ROW\n",1).is_err());}
}
