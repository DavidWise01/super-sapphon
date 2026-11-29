//! SAPPHON-293: source-owned cross-custodian challenge and enrollment fork audit.
//! Every input must requalify through the native 292 -> 291 signature chain.
use std::{collections::BTreeMap,env,path::Path,process::{self,Command}};
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn safe(s:&str)->bool{!s.is_empty()&&s.len()<=80&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn parse(raw:&[u8])->Result<BTreeMap<String,String>,String>{
 let s=std::str::from_utf8(raw).map_err(|_|"UPSTREAM_UTF8_HOLD")?;
 if s.len()>4096||s.lines().count()!=1||!s.ends_with('\n'){return Err("UPSTREAM_LINE_BOUND_HOLD".into());}
 let mut parts=s.trim_end_matches('\n').split('|');
 if parts.next()!=Some("SAPPHON292")||parts.next()!=Some("1"){return Err("UPSTREAM_SCHEMA_HOLD".into());}
 let mut map:BTreeMap<String,String>=BTreeMap::new();
 for part in parts{
  let (k,v)=part.split_once('=').ok_or("UPSTREAM_FIELD_HOLD")?;
  if !safe(k)||v.is_empty()||v.len()>128||!v.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-.:".contains(&b))||map.insert(k.into(),v.into()).is_some(){return Err("UPSTREAM_DUPLICATE_OR_BAD_FIELD_HOLD".into());}
 }
 for (k,v) in [("verification","PINNED_KEY_SIGNATURE_VALID"),("independent_authentication","UNVERIFIED"),("admission","DENY"),("winner","NONE"),("recovery_authorized","false"),("decision","HOLD"),("watermark",".dlw")]{
  if map.get(k).map(String::as_str)!=Some(v){return Err(format!("UPSTREAM_INVARIANT_{k}_HOLD"));}
 }
 for k in ["custodian","enrollment_sha256","challenge","anchor_head"]{if !map.contains_key(k){return Err(format!("UPSTREAM_REQUIRED_{k}_HOLD"));}}
 if !safe(&map["custodian"])||["enrollment_sha256","challenge","anchor_head"].iter().any(|k|!hex64(&map[*k]))||map.len()!=11{return Err("UPSTREAM_FIELD_FORMAT_HOLD".into());}
 Ok(map)
}
fn verify(binary:&Path,verifier291:&Path,args:&[String])->Result<BTreeMap<String,String>,String>{
 let out=Command::new(binary).arg("verify").args(args).arg(verifier291).output().map_err(|_|"RUST292_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("SOURCE_OWNED_RECEIPT_REJECTED_HOLD".into());}
 let m=parse(&out.stdout)?;
 if m["custodian"]!=args[1]||m["challenge"]!=args[6]{return Err("UPSTREAM_ARGUMENT_MISMATCH_HOLD".into());}
 Ok(m)
}
fn classify(a:&BTreeMap<String,String>,b:&BTreeMap<String,String>)->(&'static str,Vec<&'static str>){
 let mut reasons=vec![];
 if a["challenge"]==b["challenge"]{reasons.push("CROSS_CUSTODIAN_CHALLENGE_REUSE");}
 if a["custodian"]==b["custodian"]&&a["enrollment_sha256"]!=b["enrollment_sha256"]{reasons.push("SAME_CUSTODIAN_ENROLLMENT_FORK");}
 if a["anchor_head"]!=b["anchor_head"]{reasons.push("SIGNED_ANCHOR_DIVERGENCE");}
 if a["custodian"]!=b["custodian"]{reasons.push("DIFFERENT_CUSTODIAN_CLAIMS");}
 let contradiction=reasons.iter().any(|r|*r=="CROSS_CUSTODIAN_CHALLENGE_REUSE"||*r=="SAME_CUSTODIAN_ENROLLMENT_FORK"||*r=="SIGNED_ANCHOR_DIVERGENCE");
 (if contradiction{"CONTRADICTORY_SOURCE_OWNED_HOLD"}else{"SOURCE_OWNED_CONSISTENCY_ONLY_HOLD"},reasons)
}
fn operate(a:&[String])->Result<String,String>{
 if a.len()!=18||a[1]!="compare"{return Err("USAGE compare <rust292> <rust291> <enrollA> <custA> <pubA> <receiptA> <sigA> <anchorA> <nonceA> <enrollB> <custB> <pubB> <receiptB> <sigB> <anchorB> <nonceB>".into());}
 let bin=Path::new(&a[2]);let verifier291=Path::new(&a[3]);
 let x=verify(bin,verifier291,&a[4..11])?;let y=verify(bin,verifier291,&a[11..18])?;
 let (class,reasons)=classify(&x,&y);
 let reason=if reasons.is_empty(){"NONE".into()}else{reasons.join(",")};
 Ok(format!("SAPPHON293|1|classification={class}|reasons={reason}|custodian_a={}|custodian_b={}|enrollment_a_sha256={}|enrollment_b_sha256={}|challenge_a={}|challenge_b={}|anchor_a_head={}|anchor_b_head={}|source_owned_claims=2|both_retained=true|global_replay_register=NOT_ESTABLISHED|independent_authentication=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|recovery_authorized=false|lock_cleared=false|decision=HOLD|watermark=.dlw",x["custodian"],y["custodian"],x["enrollment_sha256"],y["enrollment_sha256"],x["challenge"],y["challenge"],x["anchor_head"],y["anchor_head"]))
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");self::process::exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn sample(w:&str,n:&str,k:&str,h:&str)->BTreeMap<String,String>{[("custodian",w),("challenge",n),("enrollment_sha256",k),("anchor_head",h)].into_iter().map(|(k,v)|(k.into(),v.into())).collect()}
 #[test]fn cross_identity_nonce_reuse(){let x=sample("a","1","k1","h");let y=sample("b","1","k2","h");assert!(classify(&x,&y).1.contains(&"CROSS_CUSTODIAN_CHALLENGE_REUSE"));}
 #[test]fn enrollment_fork(){let x=sample("a","1","k1","h");let y=sample("a","2","k2","h");assert!(classify(&x,&y).1.contains(&"SAME_CUSTODIAN_ENROLLMENT_FORK"));}
 #[test]fn no_admission_by_agreement(){let x=sample("a","1","k1","h");let y=sample("b","2","k2","h");assert_eq!(classify(&x,&y).0,"SOURCE_OWNED_CONSISTENCY_ONLY_HOLD");}
 #[test]fn incomplete_upstream_fails(){assert!(parse(b"SAPPHON292|1|verification=PINNED_KEY_SIGNATURE_VALID\n").is_err());}
}
