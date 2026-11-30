//! SAPPHON-322 three source-owned receipt archives and six directional ancestry comparisons.
//! Majority matching does not establish independent custodian quorum. Always HOLD.
//! Linux SHA-256 command, native SAPPHON-320 / 319 validation. No custody authority.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(b).map_err(|_|"SHA_INPUT_HOLD")?;
 let out=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !out.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let t=String::from_utf8(out.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let hash=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(hash){return Err("SHA_FORMAT_HOLD".into());}Ok(hash.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_OR_SIZE_HOLD".into());}
 let mut out=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut out).map_err(|_|"FILE_READ_HOLD")?;
 if out.len() as u64>cap{return Err("FILE_SIZE_RACE_HOLD".into());}Ok(out)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{let tag=format!("{k}=");s.trim_end_matches('\n').split('|').find_map(|v|v.strip_prefix(&tag))}
struct Copy{slot:String,rows:Vec<String>,cp_rows:usize,cp_head:String,cp_digest:String,cp_session:String,archive_head:String}
fn checkpoint(p:&Path)->Result<(usize,String,String,String),String>{
 let raw=read(p,2048)?;let s=String::from_utf8(raw.clone()).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !s.ends_with('\n')||s.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into());}
 let lines:Vec<_>=s.lines().collect();let parts:Vec<_>=lines[0].split('|').collect();
 if parts.len()!=16||parts[0]!="SAPPHON320CP"||parts[1]!="1"||
 parts[7]!="custody=CALLER_RETAINED_UNVERIFIED"||
 parts[8]!="independent_authentication=UNVERIFIED"||
 parts[9]!="independent_witnesses=0"||parts[10]!="quorum_authority=NONE"||
 parts[11]!="admission=DENY"||parts[12]!="winner=NONE"||
 parts[13]!="recovery_authorized=false"||parts[14]!="decision=HOLD"||
 parts[15]!="watermark=.dlw"{return Err("CHECKPOINT_SCHEMA_HOLD".into());}
 let rn=field(lines[0],"rows").ok_or("CHECKPOINT_COUNT_MISSING_HOLD")?;
 let n=rn.parse::<usize>().map_err(|_|"CHECKPOINT_COUNT_FORMAT_HOLD")?;
 if n==0||n>1024||rn!=n.to_string(){return Err("CHECKPOINT_COUNT_BOUND_HOLD".into());}
 let head=field(lines[0],"head").ok_or("CHECKPOINT_HEAD_HOLD")?;
 let prefix=field(lines[0],"prefix_sha256").ok_or("CHECKPOINT_PREFIX_HOLD")?;
 let last=field(lines[0],"last_receipt_challenge").ok_or("CHECKPOINT_LAST_HOLD")?;
 let nonce=field(lines[0],"session_challenge").ok_or("CHECKPOINT_NONCE_HOLD")?;
 if ![head,prefix,last,nonce].iter().all(|v|h64(v)){return Err("CHECKPOINT_HASH_FORMAT_HOLD".into());}
 let seal=lines[1].strip_prefix("CHECKPOINT_SHA256|").ok_or("CHECKPOINT_SEAL_HOLD")?;
 if !h64(seal)||sha(format!("{}\n",lines[0]).as_bytes())?!=seal{return Err("CHECKPOINT_SEAL_INVALID_HOLD".into());}
 Ok((n,head.into(),nonce.into(),sha(&raw)?))
}
fn reference(slot:&str,cp:&Path)->Result<String,String>{
 if !["A","B","C"].contains(&slot){return Err("SLOT_NOT_ABC_HOLD".into());}
 let (n,head,session,digest)=checkpoint(cp)?;
 let body=format!("SAPPHON322REF|1|slot={slot}|checkpoint_sha256={digest}|rows={n}|head={head}|session_challenge={session}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 Ok(format!("{body}REFERENCE_SHA256|{}\n",sha(body.as_bytes())?))
}
fn load(slot:&str,bin320:&Path,bin319:&Path,cp:&Path,pin:&Path,dir:&Path,tip:&Path)->Result<Copy,String>{
 let (n,head,session,digest)=checkpoint(cp)?;
 if read(pin,2048)?!=reference(slot,cp)?.as_bytes(){return Err(format!("PIN_{slot}_REPLACED_OR_WRONG_SLOT_HOLD"));}
 let source=dir.join("custody-receipt-pairs.log");
 let before=read(&source,1048576)?;
 let o=Command::new(bin320).arg("verify").arg(cp).arg(bin319).arg(dir).arg(tip).arg(&session)
  .output().map_err(|_|format!("{slot}_NATIVE320_UNAVAILABLE_HOLD"))?;
 if !o.status.success(){return Err(format!("{slot}_NATIVE320_ANCESTRY_REJECTED_HOLD"));}
 let s=String::from_utf8(o.stdout).map_err(|_|"NATIVE320_UTF8_HOLD")?;
 if s.lines().count()!=1||!s.starts_with("SAPPHON320|1|verification=")||
 !["|retained_prefix=EXACT_SOURCE_OWNED|","|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|v|s.contains(v)){
  return Err(format!("{slot}_NATIVE320_SECURITY_HOLD"));
 }
 if !["EXACT_FROZEN_RECEIPT_HIGHWATER_HOLD","APPEND_ONLY_RECEIPT_EXTENSION_HOLD"].contains(&field(&s,"verification").unwrap_or("")){
  return Err(format!("{slot}_NATIVE320_CLASS_HOLD"));
 }
 if field(&s,"checkpoint_rows")!=Some(n.to_string().as_str())||
    field(&s,"checkpoint_head")!=Some(head.as_str())||
    field(&s,"session_challenge")!=Some(session.as_str()){
  return Err(format!("{slot}_NATIVE320_BINDING_HOLD"));
 }
 if read(&source,1048576)?!=before{return Err(format!("{slot}_ARCHIVE_CHANGED_DURING_CHECK_HOLD"));}
 let content=String::from_utf8(before).map_err(|_|"ARCHIVE_UTF8_HOLD")?;
 if !content.ends_with('\n'){return Err("ARCHIVE_TRUNCATED_HOLD".into());}
 let rows:Vec<_>=content.lines().map(str::to_owned).collect();
 if rows.len()<n||rows.len()>1024{return Err("ARCHIVE_ROWS_HOLD".into());}
 let actual=rows.last().and_then(|r|r.rsplit('|').next()).ok_or("ARCHIVE_EMPTY_HOLD")?;
 if !h64(actual)||field(&s,"current_head")!=Some(actual){return Err("ARCHIVE_CURRENT_HEAD_MISMATCH_HOLD".into());}
 let current_head=actual.to_owned();
 Ok(Copy{slot:slot.into(),rows,cp_rows:n,cp_head:head,cp_digest:digest,cp_session:session,archive_head:current_head})
}
fn relationship(a:&Copy,b:&Copy)->&'static str{
 let min=a.rows.len().min(b.rows.len());
 if a.rows[..min]!=b.rows[..min]{return "FORK";}
 if a.rows.len()==b.rows.len(){"EQUAL"}
 else if a.rows.len()<b.rows.len(){"ANCESTOR"}else{"DESCENDANT"}
}
fn classify(a:&Copy,b:&Copy,c:&Copy)->&'static str{
 let ab=relationship(a,b)=="EQUAL";let ac=relationship(a,c)=="EQUAL";let bc=relationship(b,c)=="EQUAL";
 if ab&&ac{"THREE_MATCHING_SOURCE_OWNED_HOLD"}
 else if ab{"TWO_MATCHING_AB_ONE_DIVERGENT_C_HOLD"}
 else if ac{"TWO_MATCHING_AC_ONE_DIVERGENT_B_HOLD"}
 else if bc{"TWO_MATCHING_BC_ONE_DIVERGENT_A_HOLD"}
 else if ["FORK"].contains(&relationship(a,b))||
         ["FORK"].contains(&relationship(a,c))||
         ["FORK"].contains(&relationship(b,c)){"NO_MATCHING_QUORUM_FORK_HOLD"}
 else{"THREE_COMPATIBLE_DISTINCT_HEIGHTS_HOLD"}
}
fn run(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("reference"),5)=>{
   if a[4]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   Ok(reference(&a[2],Path::new(&a[3]))?.trim_end().into())
  },
  (Some("triangulate"),16)=>{
   // triangulate b320 b319 cpA refA dirA tipA cpB refB dirB tipB cpC refC dirC tipC
   let aa=load("A",Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]),Path::new(&a[7]))?;
   let bb=load("B",Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[8]),Path::new(&a[9]),Path::new(&a[10]),Path::new(&a[11]))?;
   let cc=load("C",Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[12]),Path::new(&a[13]),Path::new(&a[14]),Path::new(&a[15]))?;
   let classification=classify(&aa,&bb,&cc);
   let axes=[relationship(&aa,&bb),relationship(&bb,&aa),relationship(&aa,&cc),relationship(&cc,&aa),relationship(&bb,&cc),relationship(&cc,&bb)];
   Ok(format!("SAPPHON322|1|classification={classification}|ab={}|ba={}|ac={}|ca={}|bc={}|cb={}|rows_a={}|rows_b={}|rows_c={}|checkpoint_rows_a={}|checkpoint_rows_b={}|checkpoint_rows_c={}|checkpoint_a_sha256={}|checkpoint_b_sha256={}|checkpoint_c_sha256={}|head_a={}|head_b={}|head_c={}|session_a={}|session_b={}|session_c={}|copies=3|independently_authenticated_copies=0|majority_is_quorum=false|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
    axes[0],axes[1],axes[2],axes[3],axes[4],axes[5],
    aa.rows.len(),bb.rows.len(),cc.rows.len(),aa.cp_rows,bb.cp_rows,cc.cp_rows,
    aa.cp_digest,bb.cp_digest,cc.cp_digest,aa.archive_head,bb.archive_head,cc.archive_head,
    aa.cp_session,bb.cp_session,cc.cp_session))
  },
  _=>Err("USAGE reference <A|B|C> <checkpoint320> stdout | triangulate <rust320> <rust319> <cpA> <pinA> <dirA> <tipA> <cpB> <pinB> <dirB> <tipB> <cpC> <pinC> <dirC> <tipC>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(t)=>println!("{t}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn hashes(){assert!(!h64("bad"));assert!(h64(&"a".repeat(64)));}
}
