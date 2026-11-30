//! SAPPHON-311 — three independently *located*, SOURCE-OWNED archive observations.
//! Frozen references are caller retained; not an external authenticated custodian.
//! A source-owned 2-of-3 majority NEVER yields quorum or recovery authority.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(x:&str)->bool{x.len()==64&&x.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(bytes).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let d=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(d){return Err("SHA_FORMAT_HOLD".into());}Ok(d.into())
}
fn file(path:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err("FILE_SIZE_OR_TYPE_HOLD".into());}
 let mut b=vec![];File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(max+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>max{return Err("FILE_RACE_HOLD".into());}Ok(b)
}
fn field<'a>(s:&'a str,key:&str)->Option<&'a str>{
 let prefix=format!("{key}=");s.trim().split('|').find_map(|f|f.strip_prefix(&prefix))
}
struct Freeze{checkpoints:[String;3],tips:[String;3],seal:String}
fn freeze_text(checkpoints:&[String;3],tips:&[String;3])->Result<String,String>{
 if !checkpoints.iter().chain(tips.iter()).all(|v|h64(v)){return Err("FREEZE_FIELDS_HOLD".into());}
 let mut body=String::new();
 for i in 0..3{
  body+=&format!("SAPPHON311FREEZE|1|slot={}|checkpoint_sha256={}|tip_sha256={}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",["A","B","C"][i],checkpoints[i],tips[i]);
 }
 Ok(format!("{body}FREEZE_SHA256|{}\n",sha(body.as_bytes())?))
}
fn freeze(paths:&[String])->Result<String,String>{
 let cp=[sha(&file(Path::new(&paths[0]),2048)?)?,sha(&file(Path::new(&paths[2]),2048)?)?,sha(&file(Path::new(&paths[4]),2048)?)?];
 let tip=[sha(&file(Path::new(&paths[1]),2048)?)?,sha(&file(Path::new(&paths[3]),2048)?)?,sha(&file(Path::new(&paths[5]),2048)?)?];
 freeze_text(&cp,&tip)
}
fn parse_freeze(path:&Path)->Result<Freeze,String>{
 let s=String::from_utf8(file(path,2048)?).map_err(|_|"FREEZE_UTF8_HOLD")?;
 if !s.ends_with('\n')||s.lines().count()!=4{return Err("FREEZE_LINES_HOLD".into());}
 let l:Vec<_>=s.lines().collect();let mut cp=Vec::new();let mut tips=Vec::new();
 for (i,line) in l.iter().take(3).enumerate(){
  let f:Vec<_>=line.split('|').collect();
  if f.len()!=10||f[0]!="SAPPHON311FREEZE"||f[1]!="1"||f[2]!=format!("slot={}",["A","B","C"][i])||
   f[5]!="custody=CALLER_RETAINED_UNVERIFIED"||f[6]!="independent_authentication=UNVERIFIED"||
   f[7]!="recovery_authorized=false"||f[8]!="decision=HOLD"||f[9]!="watermark=.dlw"{return Err("FREEZE_SCHEMA_HOLD".into());}
  let checkpoint=f[3].strip_prefix("checkpoint_sha256=").ok_or("FREEZE_CHECKPOINT_HOLD")?;
  let tip=f[4].strip_prefix("tip_sha256=").ok_or("FREEZE_TIP_HOLD")?;
  cp.push(checkpoint.into());tips.push(tip.into());
 }
 let cp:[String;3]=cp.try_into().map_err(|_|"FREEZE_CHECKPOINT_COUNT_HOLD")?;
 let tips:[String;3]=tips.try_into().map_err(|_|"FREEZE_TIP_COUNT_HOLD")?;
 let expected=freeze_text(&cp,&tips)?;
 if s!=expected{return Err("FREEZE_SELF_DIGEST_MISMATCH_HOLD".into());}
 let seal=l[3].strip_prefix("FREEZE_SHA256|").ok_or("FREEZE_SEAL_HOLD")?;
 Ok(Freeze{checkpoints:cp,tips,seal:seal.into()})
}
struct Obs{cp_hash:String,tip_hash:String,head:String,nonce:String,rows:usize,exact:bool,tip_exact:bool}
fn audit(native308:&Path,native307:&Path,archive:&Path,tip:&Path,cp:&Path,fr_cp:&str,fr_tip:&str)->Result<Obs,String>{
 let cp_data=file(cp,2048)?;
 let cp_hash=sha(&cp_data)?;
 let tip_hash=sha(&file(tip,2048)?)?;
 let cp_text=String::from_utf8(cp_data).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 let nonce=field(cp_text.lines().next().ok_or("CHECKPOINT_EMPTY_HOLD")?,"challenge").ok_or("CHECKPOINT_NONCE_HOLD")?;
 if !h64(nonce){return Err("CHECKPOINT_NONCE_INVALID_HOLD".into());}
 let o=Command::new(native308).arg("verify").arg(cp).arg(native307).arg(archive).arg(tip).arg(nonce)
  .output().map_err(|_|"NATIVE308_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE308_LINEAGE_REJECTED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"NATIVE308_UTF8_HOLD")?;
 if s.lines().count()!=1||!s.starts_with("SAPPHON308|1|verification=")||
 !["|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|s.contains(v)){return Err("NATIVE308_SECURITY_FIELDS_HOLD".into());}
 let class=field(&s,"verification").ok_or("NATIVE308_CLASS_HOLD")?;
 if !["EXACT_SOURCE_OWNED_PREFIX_HOLD","APPEND_ONLY_EXTENSION_HOLD"].contains(&class){return Err("NATIVE308_CLASS_INVALID_HOLD".into());}
 let head=field(&s,"checkpoint_head").ok_or("NATIVE308_HEAD_HOLD")?;
 let rows=field(&s,"checkpoint_rows").ok_or("NATIVE308_ROWS_HOLD")?.parse::<usize>().map_err(|_|"NATIVE308_ROWS_FORMAT_HOLD")?;
 if !h64(head)||rows==0||rows>1024||field(&s,"challenge")!=Some(nonce){return Err("NATIVE308_BINDING_HOLD".into());}
 let exact=cp_hash==fr_cp;let tip_exact=tip_hash==fr_tip;
 Ok(Obs{cp_hash,tip_hash,head:head.into(),nonce:nonce.into(),rows,exact,tip_exact})
}
fn classify(o:&[Obs;3])->&'static str{
 let matches=o.iter().filter(|x|x.exact).count();
 let ab=o[0].head==o[1].head&&o[0].rows==o[1].rows&&o[0].nonce==o[1].nonce;
 let ac=o[0].head==o[2].head&&o[0].rows==o[2].rows&&o[0].nonce==o[2].nonce;
 let bc=o[1].head==o[2].head&&o[1].rows==o[2].rows&&o[1].nonce==o[2].nonce;
 if matches==3{"THREE_FROZEN_REFERENCES_INTACT_HOLD"}
 else if matches==1&&ab&&!ac&&!bc&&o[2].exact{"TWO_REWRITTEN_MATCH_ONE_FROZEN_MINORITY_HOLD"}
 else if matches==1{"ONE_FROZEN_REFERENCE_SURVIVES_HOLD"}
 else if matches==2{"ONE_REFERENCE_CHANGED_HOLD"}
 else{"ALL_FROZEN_REFERENCES_CHANGED_HOLD"}
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("freeze"),9)=>{
   if a[8]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   Ok(freeze(&a[2..8])?.trim_end_matches('\n').into())
  },
  (Some("assess"),14)=>{
   let frozen=parse_freeze(Path::new(&a[4]))?;
   let mut obs=Vec::new();
   for i in 0..3{
    let base=5+3*i;
    obs.push(audit(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[base]),Path::new(&a[base+1]),Path::new(&a[base+2]),&frozen.checkpoints[i],&frozen.tips[i])?);
   }
   let x:[Obs;3]=obs.try_into().map_err(|_|"OBS_COUNT_HOLD")?;
   let class=classify(&x);
   let same_ab=x[0].head==x[1].head&&x[0].rows==x[1].rows&&x[0].nonce==x[1].nonce;
   Ok(format!("SAPPHON311|1|classification={class}|frozen_manifest_sha256={}|frozen_a={}|frozen_b={}|frozen_c={}|tip_frozen_a={}|tip_frozen_b={}|tip_frozen_c={}|majority_ab_agree={same_ab}|head_a={}|head_b={}|head_c={}|rows_a={}|rows_b={}|rows_c={}|challenge_a={}|challenge_b={}|challenge_c={}|minority_retained=true|structural_majority_authority=NONE|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
    frozen.seal,x[0].exact,x[1].exact,x[2].exact,x[0].tip_exact,x[1].tip_exact,x[2].tip_exact,
    x[0].head,x[1].head,x[2].head,x[0].rows,x[1].rows,x[2].rows,x[0].nonce,x[1].nonce,x[2].nonce))
  },
  _=>Err("USAGE freeze <checkpointA> <tipA> <checkpointB> <tipB> <checkpointC> <tipC> stdout | assess <rust308> <rust307> <frozen_manifest> <archiveA> <tipA> <cpA> <archiveB> <tipB> <cpB> <archiveC> <tipC> <cpC>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn o(exact:bool,head:&str)->Obs{Obs{cp_hash:"a".repeat(64),tip_hash:"b".repeat(64),head:head.repeat(64),nonce:"1".repeat(64),rows:1,exact,tip_exact:exact}}
 #[test]fn hash_known(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn frozen_minority(){assert_eq!(classify(&[o(false,"f"),o(false,"f"),o(true,"a")]),"TWO_REWRITTEN_MATCH_ONE_FROZEN_MINORITY_HOLD");}
 #[test]fn identical_frozen(){assert_eq!(classify(&[o(true,"a"),o(true,"a"),o(true,"a")]),"THREE_FROZEN_REFERENCES_INTACT_HOLD");}
 #[test]fn all_replaced(){assert_eq!(classify(&[o(false,"f"),o(false,"f"),o(false,"f")]),"ALL_FROZEN_REFERENCES_CHANGED_HOLD");}
}
