//! SAPPHON-339: three signed-challenge source-owned registries, six direction ancestry.
//! Matching copies ≠ independent custodians. All outcomes HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn digest(data:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(data).map_err(|_|"SHA_INPUT_HOLD")?;
 let out=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !out.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let t=String::from_utf8(out.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let v=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(v){return Err("SHA_FORMAT_HOLD".into());}Ok(v.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_RACE_HOLD".into());}Ok(b)
}
fn field<'a>(t:&'a str,k:&str)->Option<&'a str>{let q=format!("{k}=");t.split('|').find_map(|x|x.strip_prefix(&q))}
struct Cp{count:usize,head:String,first:String,nonce:String,hash:String}
fn cp(path:&Path)->Result<Cp,String>{
 let bytes=read(path,2048)?;let t=String::from_utf8(bytes.clone()).map_err(|_|"CP_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("CP_LINES_HOLD".into());}
 let lines:Vec<_>=t.lines().collect();let f:Vec<_>=lines[0].split('|').collect();
 if f.len()!=17||f[0]!="SAPPHON338CHECKPOINT"||f[1]!="1"||
 f[8]!="custody=CALLER_RETAINED_UNVERIFIED"||f[9]!="independent_authentication=UNVERIFIED"||
 f[10]!="independent_witnesses=0"||f[11]!="quorum_authority=NONE"||
 f[12]!="admission=DENY"||f[13]!="winner=NONE"||
 f[14]!="recovery_authorized=false"||f[15]!="decision=HOLD"||f[16]!="watermark=.dlw"{
  return Err("CP_SECURITY_SCHEMA_HOLD".into());
 }
 let count_str=field(lines[0],"rows").ok_or("CP_ROWS_HOLD")?;
 let count=count_str.parse::<usize>().map_err(|_|"CP_ROWS_FORMAT_HOLD")?;
 if count==0||count>1024||count_str!=count.to_string(){return Err("CP_ROWS_BOUND_HOLD".into());}
 for k in ["head","prefix_sha256","first_frozen_dual_checkpoint_sha256","last_consumed_challenge","session_challenge"]{
  if !hex(field(lines[0],k).ok_or("CP_FIELD_MISSING_HOLD")?){return Err("CP_FIELD_FORMAT_HOLD".into());}
 }
 let seal=lines[1].strip_prefix("CHECKPOINT_SHA256|").ok_or("CP_SEAL_HOLD")?;
 if !hex(seal)||digest(format!("{}\n",lines[0]).as_bytes())?!=seal{return Err("CP_SEAL_CHANGED_HOLD".into());}
 Ok(Cp{count,head:field(lines[0],"head").unwrap().into(),first:field(lines[0],"first_frozen_dual_checkpoint_sha256").unwrap().into(),
 nonce:field(lines[0],"session_challenge").unwrap().into(),hash:digest(&bytes)?})
}
fn reference(slot:&str,cp_path:&Path)->Result<String,String>{
 if !["A","B","C"].contains(&slot){return Err("SLOT_INVALID_HOLD".into());}
 let c=cp(cp_path)?;
 let body=format!("SAPPHON339REFERENCE|1|slot={slot}|checkpoint_sha256={}|rows={}|head={}|session_challenge={}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",c.hash,c.count,c.head,c.nonce);
 Ok(format!("{body}REFERENCE_SHA256|{}\n",digest(body.as_bytes())?))
}
struct Copy{rows:Vec<String>,cp:Cp,head:String}
fn load(slot:&str,bin338:&Path,bin337:&Path,checkpoint:&Path,reference_path:&Path,registry:&Path,tip:&Path)->Result<Copy,String>{
 let c=cp(checkpoint)?;
 if read(reference_path,2048)?!=reference(slot,checkpoint)?.as_bytes(){return Err(format!("REFERENCE_{slot}_SUBSTITUTED_HOLD"));}
 let ledger_path=registry.join("dual-history-challenges-337.log");
 let before=read(&ledger_path,1048576)?;
 if before.is_empty()||!before.ends_with(b"\n"){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let o=Command::new(bin338).arg("verify").arg(checkpoint).arg(bin337).arg(registry).arg(tip).arg(&c.nonce)
  .output().map_err(|_|"NATIVE338_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err(format!("NATIVE338_{slot}_HISTORICAL_PREFIX_REJECTED_HOLD"));}
 let t=String::from_utf8(o.stdout).map_err(|_|"NATIVE338_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.starts_with("SAPPHON338|1|verification=")||
 !["|historical_prefix=EXACT_SOURCE_OWNED|","|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|t.contains(x)){
  return Err("NATIVE338_SECURITY_HOLD".into());
 }
 let status=field(&t,"verification").ok_or("NATIVE338_STATUS_HOLD")?;
 if !["EXACT_SIGNED_CHALLENGE_HISTORY_HOLD","APPEND_ONLY_SIGNED_CHALLENGE_EXTENSION_HOLD"].contains(&status){
  return Err("NATIVE338_CLASS_HOLD".into());
 }
 if read(&ledger_path,1048576)?!=before{return Err("LEDGER_CHANGED_DURING_CHECK_HOLD".into());}
 let body=String::from_utf8(before).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let rows:Vec<String>=body.lines().map(str::to_owned).collect();
 if rows.len()<c.count||rows.len()>1024{return Err("LEDGER_ROWS_HOLD".into());}
 let h=rows.last().and_then(|r|r.rsplit('|').next()).ok_or("LEDGER_EMPTY_HOLD")?;
 if !hex(h)||field(&t,"current_head")!=Some(h){return Err("LEDGER_CURRENT_HEAD_MISMATCH_HOLD".into());}
 let head=h.to_owned();
 Ok(Copy{rows,cp:c,head})
}
fn relation(a:&Copy,b:&Copy)->&'static str{
 let n=a.rows.len().min(b.rows.len());
 if a.rows[..n]!=b.rows[..n]{"FORK"}
 else if a.rows.len()==b.rows.len(){"EQUAL"}
 else if a.rows.len()<b.rows.len(){"ANCESTOR"}
 else{"DESCENDANT"}
}
fn class(a:&Copy,b:&Copy,c:&Copy)->&'static str{
 let ab=relation(a,b)=="EQUAL";let ac=relation(a,c)=="EQUAL";let bc=relation(b,c)=="EQUAL";
 if ab&&ac{"THREE_MATCHING_SOURCE_OWNED_HOLD"}
 else if ab{"TWO_MATCHING_AB_DIVERGENT_C_HOLD"}
 else if ac{"TWO_MATCHING_AC_DIVERGENT_B_HOLD"}
 else if bc{"TWO_MATCHING_BC_DIVERGENT_A_HOLD"}
 else if ["FORK"].iter().any(|s|s==&relation(a,b)||s==&relation(a,c)||s==&relation(b,c)){"THREE_WAY_FORK_NO_QUORUM_HOLD"}
 else{"THREE_COMPATIBLE_DISTINCT_HEIGHTS_HOLD"}
}
fn run(args:&[String])->Result<String,String>{
 match (args.get(1).map(String::as_str),args.len()){
  (Some("reference"),5) if args[4]=="stdout"=>Ok(reference(&args[2],Path::new(&args[3]))?.trim_end().into()),
  (Some("triangulate"),16)=>{
   let b338=Path::new(&args[2]);let b337=Path::new(&args[3]);
   let a=load("A",b338,b337,Path::new(&args[4]),Path::new(&args[5]),Path::new(&args[6]),Path::new(&args[7]))?;
   let b=load("B",b338,b337,Path::new(&args[8]),Path::new(&args[9]),Path::new(&args[10]),Path::new(&args[11]))?;
   let c=load("C",b338,b337,Path::new(&args[12]),Path::new(&args[13]),Path::new(&args[14]),Path::new(&args[15]))?;
   let kind=class(&a,&b,&c);
   Ok(format!("SAPPHON339|1|classification={kind}|ab={}|ba={}|ac={}|ca={}|bc={}|cb={}|rows_a={}|rows_b={}|rows_c={}|checkpoint_rows_a={}|checkpoint_rows_b={}|checkpoint_rows_c={}|head_a={}|head_b={}|head_c={}|checkpoint_a_sha256={}|checkpoint_b_sha256={}|checkpoint_c_sha256={}|caller_retained_copies=3|independently_authenticated_copies=0|majority_is_quorum=false|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
    relation(&a,&b),relation(&b,&a),relation(&a,&c),relation(&c,&a),relation(&b,&c),relation(&c,&b),
    a.rows.len(),b.rows.len(),c.rows.len(),a.cp.count,b.cp.count,c.cp.count,a.head,b.head,c.head,a.cp.hash,b.cp.hash,c.cp.hash))
  },
  _=>Err("USAGE reference <A|B|C> <cp338> stdout | triangulate <rust338> <rust337> <cpA> <refA> <registryA> <tipA> <cpB> <refB> <registryB> <tipB> <cpC> <refC> <registryC> <tipC>".into())
 }
}
fn main(){let args:Vec<_>=env::args().collect();match run(&args){Ok(t)=>println!("{t}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(digest(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn slot_gate(){assert!(reference("Z",Path::new("missing")).is_err());}
}
