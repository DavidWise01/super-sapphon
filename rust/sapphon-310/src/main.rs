//! SAPPHON-310: three-session checkpoint reconciliation by three native 309 calls.
//! Three source-owned claims are NOT independently authenticated quorum.
use std::{env,path::Path,process::{Command,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{
 let tag=format!("{k}=");s.trim_end_matches('\n').split('|').find_map(|p|p.strip_prefix(&tag))
}
struct Pair{kind:String,rows:[usize;2],heads:[String;2],challenges:[String;2]}
fn parse(s:&str)->Result<Pair,String>{
 if s.len()>4096||s.lines().count()!=1||!s.starts_with("SAPPHON309|1|")||
 !["|both_references=EXACT_CALLER_RETAINED|","|both_checkpoint_ancestries=VALID_SOURCE_OWNED|","|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|","|watermark=.dlw"].iter().all(|v|s.contains(v)){return Err("PAIR_SECURITY_SCHEMA_HOLD".into());}
 let kind=field(s,"classification").ok_or("PAIR_CLASS_HOLD")?;
 if !["MATCHED_CHECKPOINT_ANCESTRY_HOLD","A_ANCESTOR_OF_B_HOLD","B_ANCESTOR_OF_A_HOLD","CROSS_SESSION_CHALLENGE_MISMATCH_HOLD"].contains(&kind){return Err("PAIR_CLASS_INVALID_HOLD".into());}
 let number=|k:&str|->Result<usize,String>{
  let v=field(s,k).ok_or(format!("PAIR_{k}_MISSING_HOLD"))?;
  let n=v.parse::<usize>().map_err(|_|format!("PAIR_{k}_INVALID_HOLD"))?;
  if n==0||n>1024||v!=n.to_string(){return Err(format!("PAIR_{k}_NONCANONICAL_HOLD"));}Ok(n)
 };
 let rows=[number("rows_a")?,number("rows_b")?];
 let str64=|k:&str|->Result<String,String>{
  let v=field(s,k).ok_or(format!("PAIR_{k}_MISSING_HOLD"))?;
  if !h64(v){return Err(format!("PAIR_{k}_FORMAT_HOLD"));}Ok(v.into())
 };
 let heads=[str64("head_a")?,str64("head_b")?];
 let challenges=[str64("challenge_a")?,str64("challenge_b")?];
 let expect=if challenges[0]!=challenges[1]{"CROSS_SESSION_CHALLENGE_MISMATCH_HOLD"}
 else if rows[0]==rows[1]&&heads[0]==heads[1]{"MATCHED_CHECKPOINT_ANCESTRY_HOLD"}
 else if rows[0]<rows[1]{"A_ANCESTOR_OF_B_HOLD"}
 else if rows[1]<rows[0]{"B_ANCESTOR_OF_A_HOLD"}
 else{return Err("SAME_HEIGHT_CONFLICTING_HEADS_HOLD".into());};
 if kind!=expect{return Err("PAIR_CLASS_CONTRADICTION_HOLD".into());}
 Ok(Pair{kind:kind.into(),rows,heads,challenges})
}
fn check(native309:&Path,base:&[String],cp_a:&str,ref_a:&str,cp_b:&str,ref_b:&str)->Result<Pair,String>{
 let o=Command::new(native309).arg("compare").args(base).arg(cp_a).arg(ref_a).arg(cp_b).arg(ref_b).output().map_err(|_|"NATIVE309_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE309_REFERENCE_OR_ANCESTRY_REJECTED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"NATIVE309_UTF8_HOLD")?;
 parse(&s)
}
fn evaluate(ab:&Pair,ac:&Pair,bc:&Pair)->Result<String,String>{
 if ab.rows[0]!=ac.rows[0]||ab.heads[0]!=ac.heads[0]||ab.challenges[0]!=ac.challenges[0]||
 ab.rows[1]!=bc.rows[0]||ab.heads[1]!=bc.heads[0]||ab.challenges[1]!=bc.challenges[0]||
 ac.rows[1]!=bc.rows[1]||ac.heads[1]!=bc.heads[1]||ac.challenges[1]!=bc.challenges[1]{
  return Err("CROSS_PAIR_CHECKPOINT_INCONSISTENCY_HOLD".into());
 }
 let challenges=[ab.challenges[0].as_str(),ab.challenges[1].as_str(),ac.challenges[1].as_str()];
 let uniform=challenges.iter().all(|x|*x==challenges[0]);
 let equal_ab=ab.rows[0]==ab.rows[1]&&ab.heads[0]==ab.heads[1];
 let equal_ac=ac.rows[0]==ac.rows[1]&&ac.heads[0]==ac.heads[1];
 let equal_bc=bc.rows[0]==bc.rows[1]&&bc.heads[0]==bc.heads[1];
 let matched=(equal_ab as usize)+(equal_ac as usize)+(equal_bc as usize);
 let class=if !uniform{"THREE_SESSION_CHALLENGE_DISAGREEMENT_HOLD"}
 else if matched==3{"THREE_MATCHED_CHECKPOINTS_HOLD"}
 else if matched==1{"TWO_MATCHED_ONE_DISTINCT_NO_QUORUM_HOLD"}
 else{"THREE_DISTINCT_CHECKPOINT_PREFIXES_HOLD"};
 Ok(format!("SAPPHON310|1|classification={class}|ab={}|ac={}|bc={}|matching_pairs={matched}|rows_a={}|rows_b={}|rows_c={}|head_a={}|head_b={}|head_c={}|challenge_a={}|challenge_b={}|challenge_c={}|three_checkpoints_retained=true|minority_retained=true|structural_majority_authority=NONE|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
 ab.kind,ac.kind,bc.kind,ab.rows[0],ab.rows[1],ac.rows[1],ab.heads[0],ab.heads[1],ac.heads[1],challenges[0],challenges[1],challenges[2]))
}
fn operate(a:&[String])->Result<String,String>{
 // triangulate 309 308 307 archive tip cpA refA_A cpB refB_A refB_B cpC refC_B
 if a.len()!=14||a[1]!="triangulate"{return Err("USAGE triangulate <rust309> <rust308> <rust307> <archive> <tip> <cpA> <refA_A> <cpB> <refB_A> <refB_B> <cpC> <refC_B>".into());}
 let base=&a[3..7]; // rust308 rust307 archive tip
 let ab=check(Path::new(&a[2]),base,&a[7],&a[8],&a[9],&a[11])?;
 let ac=check(Path::new(&a[2]),base,&a[7],&a[8],&a[12],&a[13])?;
 let bc=check(Path::new(&a[2]),base,&a[9],&a[10],&a[12],&a[13])?;
 evaluate(&ab,&ac,&bc)
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn p(a:usize,b:usize,ha:&str,hb:&str,ca:&str,cb:&str)->Pair{
  Pair{kind:"MATCHED_CHECKPOINT_ANCESTRY_HOLD".into(),rows:[a,b],heads:[ha.repeat(64),hb.repeat(64)],challenges:[ca.repeat(64),cb.repeat(64)]}
 }
 #[test]fn three_identical(){let x=p(1,1,"a","a","c","c");assert!(evaluate(&x,&x,&x).unwrap().contains("THREE_MATCHED_CHECKPOINTS_HOLD"));}
 #[test]fn minority_retained(){let ab=p(1,1,"a","a","c","c");let ac=p(1,2,"a","b","c","c");let bc=p(1,2,"a","b","c","c");assert!(evaluate(&ab,&ac,&bc).unwrap().contains("TWO_MATCHED_ONE_DISTINCT_NO_QUORUM_HOLD"));}
 #[test]fn disagreement(){let ab=p(1,1,"a","a","c","d");let ac=p(1,1,"a","a","c","e");let bc=p(1,1,"a","a","d","e");assert!(evaluate(&ab,&ac,&bc).unwrap().contains("THREE_SESSION_CHALLENGE_DISAGREEMENT_HOLD"));}
 #[test]fn inconsistent_pair_reject(){let ab=p(1,1,"a","a","c","c");let ac=p(1,1,"b","b","c","c");assert!(evaluate(&ab,&ac,&ab).is_err());}
 #[test]fn hostile_upstream(){assert!(parse("SAPPHON309|1|classification=MATCHED_CHECKPOINT_ANCESTRY_HOLD\n").is_err());}
}
