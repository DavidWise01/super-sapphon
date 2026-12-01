//! SAPPHON-346: append-only source-owned custody-receipt journal.
//! A local file is NOT an independent custodian; all decisions remain HOLD.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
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
fn header(f:&str)->String{
 format!("SAPPHON346JOURNAL|1|freeze_sha256={f}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n")
}
fn entry(n:u64,epoch:u64,challenge:&str,attest:&str,previous:&str,freeze:&str)->Result<String,String>{
 let body=format!("SAPPHON346|1|sequence={n}|epoch={epoch}|challenge={challenge}|attestation_sha256={attest}|previous={previous}|freeze_sha256={freeze}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
 Ok(format!("{body}|sha256={}\n",sha(body.as_bytes())?))
}
struct State{n:u64,last_epoch:Option<u64>,head:String,seen:HashSet<String>}
fn parse(data:&[u8],freeze:&str)->Result<State,String>{
 let t=std::str::from_utf8(data).map_err(|_|"JOURNAL_UTF8_HOLD")?;
 if !t.ends_with('\n'){return Err("JOURNAL_TRUNCATED_HOLD".into())}
 let mut it=t.lines();
 if it.next()!=Some(header(freeze).trim_end()){return Err("JOURNAL_HEADER_HOLD".into())}
 let mut head=sha(header(freeze).as_bytes())?;
 let mut last_epoch=None;
 let mut seen=HashSet::new();let mut n=0u64;
 for line in it{
  n=n.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let epoch_text=field(line,"epoch").ok_or("EPOCH_MISSING_HOLD")?;
  let epoch=epoch_text.parse::<u64>().map_err(|_|"EPOCH_INVALID_HOLD")?;
  if epoch_text!=epoch.to_string(){return Err("EPOCH_NONCANONICAL_HOLD".into())}
  if last_epoch.is_some_and(|x|epoch<=x){return Err("STALE_EPOCH_HOLD".into())}
  let challenge=field(line,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?;
  let attestation=field(line,"attestation_sha256").ok_or("ATTESTATION_MISSING_HOLD")?;
  if !h64(challenge)||!h64(attestation)||!seen.insert(challenge.to_owned()){return Err("CHALLENGE_REPLAY_HOLD".into())}
  let canonical=entry(n,epoch,challenge,attestation,&head,freeze)?;
  if format!("{line}\n")!=canonical{return Err("JOURNAL_CHAIN_HOLD".into())}
  head=field(line,"sha256").ok_or("ENTRY_HASH_HOLD")?.to_owned();
  last_epoch=Some(epoch);
 }
 Ok(State{n,last_epoch,head,seen})
}
struct Guard(PathBuf);
impl Drop for Guard{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn lock(p:&Path)->Result<Guard,String>{
 let path=PathBuf::from(format!("{}.lock",p.display()));
 let mut f=OpenOptions::new().write(true).create_new(true).open(&path).map_err(|_|"JOURNAL_LOCK_HOLD")?;
 f.write_all(b"SAPPHON346_LOCK\n").map_err(|_|"LOCK_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"LOCK_SYNC_HOLD")?;
 Ok(Guard(path))
}
fn init(path:&Path,freeze:&str)->Result<String,String>{
 if !h64(freeze){return Err("FREEZE_INVALID_HOLD".into())}
 let _g=lock(path)?;
 let mut f=OpenOptions::new().create_new(true).write(true).open(path).map_err(|_|"JOURNAL_EXISTS_HOLD")?;
 f.write_all(header(freeze).as_bytes()).map_err(|_|"INIT_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"INIT_SYNC_HOLD")?;
 Ok("SAPPHON346|1|journal=INITIALIZED|highwater=0|custody=SOURCE_OWNED_UNVERIFIED|decision=HOLD|watermark=.dlw".into())
}
fn audit(path:&Path,freeze:&str)->Result<String,String>{
 if !h64(freeze){return Err("FREEZE_INVALID_HOLD".into())}
 let _g=lock(path)?;
 let s=parse(&read(path,CAP)?,freeze)?;
 Ok(format!("SAPPHON346|1|audit=SOURCE_OWNED_CHAIN_VALID|highwater={}|head={}|independent_witnesses=0|admission=DENY|decision=HOLD|watermark=.dlw",s.n,s.head))
}
fn record(a:&[String])->Result<String,String>{
 // record <journal> <freeze> <rust345> <16 native-345 verify arguments>
 if a.len()!=21{return Err("RECORD_ARGS_HOLD".into())}
 let journal=Path::new(&a[2]);let freeze=&a[3];
 if !h64(freeze)||a[14]!=*freeze{return Err("FREEZE_CONTEXT_HOLD".into())}
 let challenge=&a[15];let attest_hash=&a[20];
 if !h64(challenge)||!h64(attest_hash){return Err("CHALLENGE_OR_PIN_HOLD".into())}
 let _g=lock(journal)?;
 let previous=read(journal,CAP)?;
 let s=parse(&previous,freeze)?;
 if s.seen.contains(challenge){return Err("CHALLENGE_ALREADY_USED_HOLD".into())}
 let attest=read(Path::new(&a[16]),2048)?;
 if sha(&attest)?!=*attest_hash{return Err("OUTSIDE_PIN_CHANGED_HOLD".into())}
 let o=Command::new(&a[4]).arg("verify").args(&a[5..21]).output().map_err(|_|"NATIVE345_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE345_REJECTED_HOLD".into())}
 let proof=String::from_utf8(o.stdout).map_err(|_|"NATIVE345_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON345|1|assessment=CHALLENGE_ATTESTED_SOURCE_OWNED_HOLD|")||
 !["|distinct_public_keys=3|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|x|proof.contains(x)){
  return Err("NATIVE345_SECURITY_BOUNDARY_HOLD".into())}
 let epoch_text=field(proof.trim_end(),"epoch").ok_or("EPOCH_MISSING_HOLD")?;
 let epoch=epoch_text.parse::<u64>().map_err(|_|"EPOCH_FORMAT_HOLD")?;
 if epoch.to_string()!=epoch_text||s.last_epoch.is_some_and(|x|epoch<=x){return Err("STALE_EPOCH_HOLD".into())}
 if previous!=read(journal,CAP)?||attest!=read(Path::new(&a[16]),2048)?{return Err("JOURNAL_OR_ATTEST_CHANGED_HOLD".into())}
 let next=s.n.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
 let line=entry(next,epoch,challenge,attest_hash,&s.head,freeze)?;
 if previous.len().saturating_add(line.len()) as u64>CAP{return Err("JOURNAL_CAPACITY_HOLD".into())}
 let mut f=OpenOptions::new().append(true).open(journal).map_err(|_|"APPEND_OPEN_HOLD")?;
 f.write_all(line.as_bytes()).map_err(|_|"APPEND_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"APPEND_SYNC_HOLD")?;
 let after=parse(&read(journal,CAP)?,freeze)?;
 if after.n!=next{return Err("POSTWRITE_HIGHWATER_HOLD".into())}
 Ok(format!("SAPPHON346|1|receipt=APPENDED_SOURCE_OWNED|highwater={next}|epoch={epoch}|challenge={challenge}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("init"),4)=>init(Path::new(&a[2]),&a[3]),
 (Some("audit"),4)=>audit(Path::new(&a[2]),&a[3]),
 (Some("record"),21)=>record(a),
 _=>Err("USAGE init <journal> <freeze64> | audit <journal> <freeze64> | record <journal> <freeze64> <rust345> <rust344> <enroll> <enrollsig> <authoritypub> <authoritypin> <claim> <claimsig> <witnesspub> <witnesspin> <freeze64> <challenge64> <attestation> <attestsig> <attestorpub> <attestorpin> <outside_attestation_sha256>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn replay_and_epoch(){let f="a".repeat(64);let mut b=header(&f).into_bytes();let head=sha(&b).unwrap();let c="b".repeat(64);let h="c".repeat(64);b.extend(entry(1,7,&c,&h,&head,&f).unwrap().bytes());let s=parse(&b,&f).unwrap();assert_eq!(s.n,1);assert_eq!(s.last_epoch,Some(7));b.extend(entry(2,7,&"d".repeat(64),&h,&s.head,&f).unwrap().bytes());assert!(parse(&b,&f).is_err())}
 #[test]fn duplicate_and_truncate(){let f="a".repeat(64);let mut b=header(&f).into_bytes();let head=sha(&b).unwrap();let c="b".repeat(64);let h="c".repeat(64);b.extend(entry(1,7,&c,&h,&head,&f).unwrap().bytes());let s=parse(&b,&f).unwrap();b.extend(entry(2,8,&c,&h,&s.head,&f).unwrap().bytes());assert!(parse(&b,&f).is_err());b.pop();assert!(parse(&b,&f).is_err())}
}