//! SAPPHON-347: fixed outside-pinned SAPPHON-346 receipt ancestry, always HOLD.
//! An externally supplied digest proves rollback only if its custody is genuinely independent.
use std::{collections::HashSet,env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let h=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?.to_string();
 if !h64(&h){return Err("SHA_FORMAT_HOLD".into())}Ok(h)
}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut b=vec![];File::open(path).map_err(|_|"OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"READ_HOLD")?;
 if b.len() as u64>cap{return Err("READ_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{s.split('|').find_map(|x|x.strip_prefix(&format!("{k}=")))}
struct History{freeze:String,heads:Vec<String>,last_epoch:Option<u64>}
fn history(data:&[u8])->Result<History,String>{
 let t=std::str::from_utf8(data).map_err(|_|"JOURNAL_UTF8_HOLD")?;
 if !t.ends_with('\n'){return Err("JOURNAL_TRUNCATED_HOLD".into())}
 let mut lines=t.lines();let header=lines.next().ok_or("JOURNAL_EMPTY_HOLD")?;
 let freeze=field(header,"freeze_sha256").ok_or("FREEZE_MISSING_HOLD")?.to_string();
 if !h64(&freeze)||header!=format!("SAPPHON346JOURNAL|1|freeze_sha256={freeze}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw"){return Err("HEADER_CHANGED_HOLD".into())}
 let mut head=sha(format!("{header}\n").as_bytes())?;let mut heads=vec![head.clone()];
 let mut seen=HashSet::new();let mut previous_epoch=None;
 for (index,line) in lines.enumerate(){
  let n=index.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let seq=u64::try_from(n).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?;
  let e=field(line,"epoch").ok_or("EPOCH_MISSING_HOLD")?;
  let epoch=e.parse::<u64>().map_err(|_|"EPOCH_INVALID_HOLD")?;
  let challenge=field(line,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?;
  let att=field(line,"attestation_sha256").ok_or("ATTESTATION_MISSING_HOLD")?;
  if e!=epoch.to_string()||previous_epoch.is_some_and(|v|epoch<=v)||!h64(challenge)||!h64(att)||!seen.insert(challenge.to_string()){return Err("REPLAY_OR_EPOCH_HOLD".into())}
  let body=format!("SAPPHON346|1|sequence={seq}|epoch={epoch}|challenge={challenge}|attestation_sha256={att}|previous={head}|freeze_sha256={freeze}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
  let digest=sha(body.as_bytes())?;
  if line!=format!("{body}|sha256={digest}"){return Err("JOURNAL_CHAIN_CHANGED_HOLD".into())}
  head=digest;heads.push(head.clone());previous_epoch=Some(epoch);
 }
 Ok(History{freeze,heads,last_epoch:previous_epoch})
}
fn receipt(seq:usize,head:&str,freeze:&str)->Result<String,String>{
 let body=format!("SAPPHON347ANCHOR|1|sequence={seq}|journal_head={head}|freeze_sha256={freeze}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 Ok(format!("{body}ANCHOR_SHA256|{}\n",sha(body.as_bytes())?))
}
fn capture(path:&Path)->Result<String,String>{
 let h=history(&read(path,CAP)?)?;let seq=h.heads.len()-1;
 let anchor=receipt(seq,&h.heads[seq],&h.freeze)?;
 Ok(format!("{anchor}EXTERNAL_PIN_SHA256|{}",sha(anchor.as_bytes())?))
}
fn verify(journal:&Path,anchor_file:&Path,expected_pin:&str)->Result<String,String>{
 if !h64(expected_pin){return Err("EXTERNAL_PIN_INVALID_HOLD".into())}
 let bytes=read(anchor_file,2048)?;
 if sha(&bytes)?!=expected_pin{return Err("EXTERNAL_PIN_MISMATCH_HOLD".into())}
 let t=std::str::from_utf8(&bytes).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if t.lines().count()!=2||!t.ends_with('\n'){return Err("ANCHOR_LINES_HOLD".into())}
 let first=t.lines().next().ok_or("ANCHOR_EMPTY_HOLD")?;
 let seq_text=field(first,"sequence").ok_or("ANCHOR_SEQUENCE_HOLD")?;
 let seq=seq_text.parse::<usize>().map_err(|_|"ANCHOR_SEQUENCE_FORMAT_HOLD")?;
 if seq_text!=seq.to_string(){return Err("ANCHOR_SEQUENCE_CANONICAL_HOLD".into())}
 let head=field(first,"journal_head").ok_or("ANCHOR_HEAD_HOLD")?;
 let freeze=field(first,"freeze_sha256").ok_or("ANCHOR_FREEZE_HOLD")?;
 if !h64(head)||!h64(freeze)||t!=receipt(seq,head,freeze)?{return Err("ANCHOR_CANONICAL_HOLD".into())}
 let jbytes=read(journal,CAP)?;let current=history(&jbytes)?;
 if current.freeze!=freeze{return Err("FROZEN_C_REPLACED_HOLD".into())}
 if seq>=current.heads.len(){return Err("ROLLBACK_BELOW_PINNED_HIGHWATER_HOLD".into())}
 if current.heads[seq]!=head{return Err("PINNED_PREFIX_REWRITTEN_HOLD".into())}
 if jbytes!=read(journal,CAP)?||bytes!=read(anchor_file,2048)?{return Err("SNAPSHOT_CHANGED_HOLD".into())}
 Ok(format!("SAPPHON347|1|comparison=FIXED_EXTERNAL_PIN_PREFIX_MATCH_HOLD|pinned_highwater={seq}|current_highwater={}|last_epoch={}|outside_pin=CALLER_SUPPLIED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",current.heads.len()-1,current.last_epoch.map_or("NONE".to_owned(),|e|e.to_string())))
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("capture"),3)=>capture(Path::new(&a[2])),
 (Some("verify"),5)=>verify(Path::new(&a[2]),Path::new(&a[3]),&a[4]),
 _=>Err("USAGE capture <journal346> | verify <journal346> <anchor347> <externally_preserved_sha256>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(t)=>println!("{t}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn header(f:&str)->String{format!("SAPPHON346JOURNAL|1|freeze_sha256={f}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n")}
 fn append(raw:&str,freeze:&str,seq:u64,epoch:u64,challenge:&str)->String{
  let prior=history(raw.as_bytes()).unwrap().heads.last().unwrap().to_string();
  let body=format!("SAPPHON346|1|sequence={seq}|epoch={epoch}|challenge={challenge}|attestation_sha256={}|previous={prior}|freeze_sha256={freeze}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw","c".repeat(64));
  format!("{raw}{body}|sha256={}\n",sha(body.as_bytes()).unwrap())
 }
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn append_history(){let f="a".repeat(64);let h=header(&f);let a=append(&h,&f,1,4,&"b".repeat(64));let b=append(&a,&f,2,5,&"d".repeat(64));assert_eq!(history(b.as_bytes()).unwrap().heads.len(),3);assert_eq!(history(a.as_bytes()).unwrap().heads[1],history(b.as_bytes()).unwrap().heads[1])}
 #[test]fn bad_epoch_and_duplicate(){let f="a".repeat(64);let h=header(&f);let a=append(&h,&f,1,4,&"b".repeat(64));let b=append(&a,&f,2,4,&"d".repeat(64));assert!(history(b.as_bytes()).is_err());let c=append(&a,&f,2,5,&"b".repeat(64));assert!(history(c.as_bytes()).is_err())}
 #[test]fn anchor_canonical(){let f="a".repeat(64);let h="b".repeat(64);assert_eq!(receipt(1,&h,&f).unwrap().lines().count(),2)}
}