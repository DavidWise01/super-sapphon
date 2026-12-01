//! SAPPHON-354: outside-pinned SAPPHON-353 witness-continuity historical prefixes.
//! Caller-supplied pins do not prove independently administered custody; always HOLD.
use std::{collections::HashSet,env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut child=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 child.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let output=child.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !output.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let s=String::from_utf8(output.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(h){return Err("SHA_FORMAT_HOLD".into())}Ok(h.into())
}
fn read(path:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut b=Vec::new();File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>limit{return Err("FILE_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(line:&'a str,name:&str)->Option<&'a str>{
 line.split('|').find_map(|x|x.strip_prefix(&format!("{name}=")))
}
struct History {freeze:String,genesis:String,authority:String,witness:String,enroll:String,heads:Vec<String>,rotations:Vec<Option<u64>>}
fn parse(raw:&[u8])->Result<History,String>{
 let t=std::str::from_utf8(raw).map_err(|_|"LOG_UTF8_HOLD")?;
 if !t.ends_with('\n'){return Err("LOG_TRUNCATION_HOLD".into())}
 let mut lines=t.lines();
 let first=lines.next().ok_or("LOG_EMPTY_HOLD")?;
 let freeze=field(first,"freeze_sha256").ok_or("FREEZE_MISSING_HOLD")?.to_string();
 let genesis=field(first,"genesis_custodian").ok_or("GENESIS_MISSING_HOLD")?.to_string();
 let authority=field(first,"authority").ok_or("AUTHORITY_MISSING_HOLD")?.to_string();
 let witness=field(first,"witness").ok_or("WITNESS_MISSING_HOLD")?.to_string();
 let enroll=field(first,"enrollment_sha256").ok_or("ENROLLMENT_MISSING_HOLD")?.to_string();
 if ![&freeze,&genesis,&authority,&witness,&enroll].iter().all(|s|hex(s))||authority==witness{
  return Err("LOG_GENESIS_FIELDS_HOLD".into())}
 let expected=format!("SAPPHON353LOG|1|freeze_sha256={freeze}|genesis_custodian={genesis}|authority={authority}|witness={witness}|enrollment_sha256={enroll}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
 if first!=expected{return Err("LOG_GENESIS_CHANGED_HOLD".into())}
 let mut head=sha(format!("{first}\n").as_bytes())?;
 let mut seen=HashSet::new();let mut heads=vec![head.clone()];
 let mut rotations=vec![None];let mut last=None;
 for (index,line) in lines.enumerate(){
  let sequence=u64::try_from(index).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let rotations_text=field(line,"rotations").ok_or("ROTATIONS_MISSING_HOLD")?;
  let n=rotations_text.parse::<u64>().map_err(|_|"ROTATIONS_INVALID_HOLD")?;
  let challenge=field(line,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?;
  let anchor=field(line,"anchor_sha256").ok_or("ANCHOR_MISSING_HOLD")?;
  if rotations_text!=n.to_string()||!hex(challenge)||!hex(anchor)||!seen.insert(challenge.to_string())||
    last.is_some_and(|v|n<=v){return Err("CROSS_SESSION_EQUIVOCATION_HOLD".into())}
  let body=format!("SAPPHON353|1|sequence={sequence}|rotations={n}|challenge={challenge}|anchor_sha256={anchor}|previous={head}|enrollment_sha256={enroll}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
  let digest=sha(body.as_bytes())?;
  if line!=format!("{body}|sha256={digest}"){return Err("HISTORICAL_LOG_CHAIN_HOLD".into())}
  head=digest;heads.push(head.clone());rotations.push(Some(n));last=Some(n);
 }
 Ok(History{freeze,genesis,authority,witness,enroll,heads,rotations})
}
fn checkpoint(h:&History,session:usize)->Result<String,String>{
 let head=h.heads.get(session).ok_or("SESSION_RANGE_HOLD")?;
 let last=h.rotations.get(session).ok_or("SESSION_ROTATION_RANGE_HOLD")?
  .map_or("NONE".to_string(),|n|n.to_string());
 let body=format!("SAPPHON354ANCHOR|1|sessions={session}|last_rotations={last}|head={head}|freeze_sha256={}|genesis_custodian={}|authority={}|witness={}|enrollment_sha256={}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",h.freeze,h.genesis,h.authority,h.witness,h.enroll);
 Ok(format!("{body}ANCHOR_SHA256|{}\n",sha(body.as_bytes())?))
}
fn capture(log:&Path)->Result<String,String>{
 let history=parse(&read(log,CAP)?)?;
 let count=history.heads.len()-1;
 let anchor=checkpoint(&history,count)?;
 Ok(format!("{anchor}OUTSIDE_SHA256|{}",sha(anchor.as_bytes())?))
}
fn verify(log:&Path,anchor:&Path,pin:&str,expected_enrollment:&str)->Result<String,String>{
 if !hex(pin)||!hex(expected_enrollment){return Err("EXTERNAL_PINS_INVALID_HOLD".into())}
 let ab=read(anchor,2048)?;
 if sha(&ab)?!=pin{return Err("OUTSIDE_PIN_SUBSTITUTION_HOLD".into())}
 let t=std::str::from_utf8(&ab).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("ANCHOR_LINES_HOLD".into())}
 let line=t.lines().next().ok_or("ANCHOR_EMPTY_HOLD")?;
 let seq=field(line,"sessions").ok_or("ANCHOR_SESSION_HOLD")?;
 let session=seq.parse::<usize>().map_err(|_|"ANCHOR_SESSION_INVALID_HOLD")?;
 if seq!=session.to_string(){return Err("ANCHOR_SESSION_NONCANONICAL_HOLD".into())}
 let before=read(log,CAP)?;let history=parse(&before)?;
 if history.enroll!=expected_enrollment{return Err("ENROLLMENT_PIN_REPLACED_HOLD".into())}
 if ab!=checkpoint(&history,session)?.as_bytes(){return Err("PINNED_HISTORY_ROLLBACK_OR_FORK_HOLD".into())}
 if before!=read(log,CAP)?||ab!=read(anchor,2048)?{return Err("FILES_CHANGED_DURING_COMPARE_HOLD".into())}
 Ok(format!("SAPPHON354|1|assessment=FIXED_PIN_WITNESS_CONTINUITY_HOLD|pinned_sessions={session}|current_sessions={}|enrollment=PIN_MATCH|outside_pin=CALLER_SUPPLIED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",history.heads.len()-1))
}
fn run(a:&[String])->Result<String,String>{
 match(a.get(1).map(String::as_str),a.len()){
  (Some("capture"),3)=>capture(Path::new(&a[2])),
  (Some("verify"),6)=>verify(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5]),
  _=>Err("USAGE capture <witness_log353> | verify <witness_log353> <checkpoint354> <fixed_outside_sha256> <pinned_enrollment_sha256>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn genesis()->String{format!("SAPPHON353LOG|1|freeze_sha256={}|genesis_custodian={}|authority={}|witness={}|enrollment_sha256={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64))}
 fn append(before:&str,seq:u64,rot:u64,challenge:&str)->String{
  let h=parse(before.as_bytes()).unwrap();
  let previous=h.heads.last().unwrap();
  let body=format!("SAPPHON353|1|sequence={seq}|rotations={rot}|challenge={challenge}|anchor_sha256={}|previous={previous}|enrollment_sha256={}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw","f".repeat(64),h.enroll);
  format!("{before}{body}|sha256={}\n",sha(body.as_bytes()).unwrap())
 }
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn prefix_survives_append(){let g=genesis();let a=append(&g,1,3,&"1".repeat(64));let b=append(&a,2,4,&"2".repeat(64));let x=parse(a.as_bytes()).unwrap();let y=parse(b.as_bytes()).unwrap();assert_eq!(checkpoint(&x,1).unwrap(),checkpoint(&y,1).unwrap())}
 #[test]fn stale_or_repeated_rejected(){let g=genesis();let a=append(&g,1,3,&"1".repeat(64));let b=append(&a,2,3,&"2".repeat(64));assert!(parse(b.as_bytes()).is_err());let c=append(&a,2,4,&"1".repeat(64));assert!(parse(c.as_bytes()).is_err())}
 #[test]fn corrupted_constitution(){let s=genesis().replace("admission=DENY","admission=ALLOW");assert!(parse(s.as_bytes()).is_err())}
}