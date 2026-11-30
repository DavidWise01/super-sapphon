//! SAPPHON-300 — three source-owned archive observations, zero quorum authority.
//! Each pair is requalified by native SAPPHON-299, which invokes native 298 audit
//! and detached anchor readback. No elected branch, admission, or recovery.
use std::{collections::BTreeMap,env,path::Path,process::{Command,exit}};
fn h64(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn attr<'a>(s:&'a str,k:&str)->Option<&'a str>{
 let tag=format!("{k}=");
 s.trim_end_matches('\n').split('|').find_map(|p|p.strip_prefix(&tag))
}
#[derive(Debug,Clone)]
struct Pair{status:String,common:usize,rows_a:usize,rows_b:usize,head_a:String,head_b:String,reuse:usize}
fn parse(s:&str)->Result<Pair,String>{
 if s.len()>4096||s.lines().count()!=1||!s.ends_with('\n')||!s.starts_with("SAPPHON299|1|")||
 !s.contains("|detached_readback=EXACT_BOTH|both_retained=true|independent_custody=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|recovery_authorized=false|lock_cleared=false|decision=HOLD|watermark=.dlw"){
  return Err("PAIR_SECURITY_FIELDS_HOLD".into());
 }
 let status=attr(s,"classification").ok_or("PAIR_CLASS_MISSING_HOLD")?;
 if !["IDENTICAL_SOURCE_OWNED_HOLD","A_PREFIX_OF_B_HOLD","B_PREFIX_OF_A_HOLD","DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD"].contains(&status){
  return Err("PAIR_CLASS_INVALID_HOLD".into());
 }
 let int=|k:&str|->Result<usize,String>{
  let v=attr(s,k).ok_or(format!("PAIR_{k}_MISSING_HOLD"))?;
  let n=v.parse::<usize>().map_err(|_|format!("PAIR_{k}_INVALID_HOLD"))?;
  if n>1024||v!=n.to_string(){return Err(format!("PAIR_{k}_FORMAT_HOLD"));}Ok(n)
 };
 let common=int("common_prefix_rows")?;
 let rows_a=int("rows_a")?;let rows_b=int("rows_b")?;
 let suffix_a=int("suffix_a")?;let suffix_b=int("suffix_b")?;
 let head_a=attr(s,"head_a").ok_or("PAIR_HEADA_HOLD")?.to_string();
 let head_b=attr(s,"head_b").ok_or("PAIR_HEADB_HOLD")?.to_string();
 let reuse=int("cross_suffix_reused_challenges")?;
 if !h64(&head_a)||!h64(&head_b)||rows_a==0||rows_b==0||
 common>rows_a.min(rows_b)||suffix_a!=rows_a-common||suffix_b!=rows_b-common{
  return Err("PAIR_COUNTS_OR_HEADS_HOLD".into());
 }
 let actual=if common==rows_a&&common==rows_b{"IDENTICAL_SOURCE_OWNED_HOLD"}
  else if common==rows_a{"A_PREFIX_OF_B_HOLD"}
  else if common==rows_b{"B_PREFIX_OF_A_HOLD"}
  else{"DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD"};
 if status!=actual{return Err("PAIR_CLASS_CONTRADICTION_HOLD".into());}
 if (status=="IDENTICAL_SOURCE_OWNED_HOLD")!=(head_a==head_b){
  // Equal terminal hashes can be treated as matching only after exact identical rows.
  return Err("PAIR_HEAD_CLASS_CONTRADICTION_HOLD".into());
 }
 Ok(Pair{status:status.into(),common,rows_a,rows_b,head_a,head_b,reuse})
}
fn pair(bin299:&Path,bin298:&Path,ar_a:&Path,an_a:&Path,ar_b:&Path,an_b:&Path)->Result<Pair,String>{
 let out=Command::new(bin299).arg("compare").arg(bin298).arg(ar_a).arg(an_a).arg(ar_b).arg(an_b).output().map_err(|_|"NATIVE299_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("PAIR_AUDIT_OR_ANCHOR_REJECTED_HOLD".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"PAIR_UTF8_HOLD")?;
 parse(&s)
}
fn classification(ab:&Pair,ac:&Pair,bc:&Pair)->&'static str{
 let identical=|p:&Pair|p.status=="IDENTICAL_SOURCE_OWNED_HOLD";
 if identical(ab)&&identical(ac)&&identical(bc){"THREE_IDENTICAL_SOURCE_OWNED_HOLD"}
 else if identical(ab){"A_B_AGREE_C_UNSELECTED_HOLD"}
 else if identical(ac){"A_C_AGREE_B_UNSELECTED_HOLD"}
 else if identical(bc){"B_C_AGREE_A_UNSELECTED_HOLD"}
 else if [&ab.status,&ac.status,&bc.status].iter().any(|s|s.contains("PREFIX")){
  "THREE_WAY_ANCESTRY_OR_PREFIX_UNRESOLVED_HOLD"
 }else{"THREE_MUTUALLY_DIVERGENT_HOLD"}
}
fn operate(a:&[String])->Result<String,String>{
 if a.len()!=10||a[1]!="reconcile"{
  return Err("USAGE reconcile <rust299> <rust298> <archiveA> <anchorA> <archiveB> <anchorB> <archiveC> <anchorC>".into());
 }
 let b299=Path::new(&a[2]);let b298=Path::new(&a[3]);
 let ab=pair(b299,b298,Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),Path::new(&a[7]))?;
 let ac=pair(b299,b298,Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[8]),Path::new(&a[9]))?;
 let bc=pair(b299,b298,Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),Path::new(&a[9]))?;
 // Pairwise observations must agree on each archive's row count and head.
 if ab.rows_a!=ac.rows_a||ab.head_a!=ac.head_a||
 ab.rows_b!=bc.rows_a||ab.head_b!=bc.head_a||
 ac.rows_b!=bc.rows_b||ac.head_b!=bc.head_b{
  return Err("CROSS_PAIR_SNAPSHOT_MISMATCH_HOLD".into());
 }
 let class=classification(&ab,&ac,&bc);
 Ok(format!("SAPPHON300|1|classification={class}|ab={}|ac={}|bc={}|common_ab={}|common_ac={}|common_bc={}|rows_a={}|rows_b={}|rows_c={}|head_a={}|head_b={}|head_c={}|cross_pair_repeated_nonce_observations={}|three_source_owned_claims=true|all_branches_retained=true|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|lock_cleared=false|decision=HOLD|watermark=.dlw",ab.status,ac.status,bc.status,ab.common,ac.common,bc.common,ab.rows_a,ab.rows_b,ac.rows_b,ab.head_a,ab.head_b,ac.head_b,ab.reuse+ac.reuse+bc.reuse))
}
fn main(){let a:Vec<String>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]
mod tests{
 use super::*;
 fn p(status:&str)->Pair{Pair{status:status.into(),common:1,rows_a:2,rows_b:2,head_a:"a".repeat(64),head_b:"b".repeat(64),reuse:0}}
 #[test]fn all_agree(){let x=p("IDENTICAL_SOURCE_OWNED_HOLD");assert_eq!(classification(&x,&x,&x),"THREE_IDENTICAL_SOURCE_OWNED_HOLD");}
 #[test]fn two_agree(){let x=p("IDENTICAL_SOURCE_OWNED_HOLD");let d=p("DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD");assert_eq!(classification(&x,&d,&d),"A_B_AGREE_C_UNSELECTED_HOLD");}
 #[test]fn prefixes_unresolved(){let p=p("A_PREFIX_OF_B_HOLD");let d=p("DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD");assert_eq!(classification(&p,&d,&d),"THREE_WAY_ANCESTRY_OR_PREFIX_UNRESOLVED_HOLD");}
 #[test]fn hostile_upstream_fails(){assert!(parse("SAPPHON299|1|classification=IDENTICAL_SOURCE_OWNED_HOLD\n").is_err());}
}
