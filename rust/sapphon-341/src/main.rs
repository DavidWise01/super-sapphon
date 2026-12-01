//! SAPPHON-341: source-owned persistent challenge registry, without quorum or recovery.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(data:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(data).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_INVALID_HOLD".into())}Ok(h.into())
}
fn read(path:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut b=vec![];File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_RACE_HOLD".into())}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{s.split('|').find_map(|f|f.strip_prefix(&format!("{k}=")))}
fn frozen(path:&Path)->Result<String,String>{
 let b=read(path,2048)?;
 let t=std::str::from_utf8(&b).map_err(|_|"FREEZE_UTF8_HOLD")?;
 if t.lines().count()!=2||!t.ends_with('\n')||!t.starts_with("SAPPHON340FREEZE|1|minority=C|")||!t.contains("|decision=HOLD|watermark=.dlw\n"){return Err("FREEZE_SCHEMA_HOLD".into())}
 let mut lines=t.lines();let body=format!("{}\n",lines.next().unwrap());let suffix=lines.next().unwrap_or("");
 if suffix!=format!("FREEZE_SHA256|{}",sha(body.as_bytes())?){return Err("FREEZE_HASH_HOLD".into())}
 Ok(sha(&b)?)
}
fn entry(n:u64,challenge:&str,prev:&str,freeze:&str)->Result<String,String>{
 let body=format!("SAPPHON341|1|sequence={n}|challenge={challenge}|previous={prev}|freeze_sha256={freeze}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
 Ok(format!("{body}|sha256={}\n",sha(body.as_bytes())?))
}
fn parse(data:&[u8],freeze:&str)->Result<(u64,String,HashSet<String>),String>{
 let t=std::str::from_utf8(data).map_err(|_|"REGISTRY_UTF8_HOLD")?;
 if !t.ends_with('\n'){return Err("REGISTRY_TRUNCATED_HOLD".into())}
 let mut lines=t.lines();let header=lines.next().ok_or("REGISTRY_EMPTY_HOLD")?;
 let expected=format!("SAPPHON341REGISTRY|1|freeze_sha256={freeze}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
 if header!=expected{return Err("REGISTRY_HEADER_HOLD".into())}
 let mut previous=sha(format!("{header}\n").as_bytes())?;
 let mut seen=HashSet::new();let mut n=0u64;
 for line in lines{
  n=n.checked_add(1).ok_or("HIGHWATER_OVERFLOW_HOLD")?;
  let challenge=field(line,"challenge").ok_or("ENTRY_CHALLENGE_HOLD")?;
  if !h64(challenge)||!seen.insert(challenge.to_string()){return Err("ENTRY_REPLAY_OR_FORMAT_HOLD".into())}
  let expected=entry(n,challenge,&previous,freeze)?;
  if format!("{line}\n")!=expected{return Err("ENTRY_CHAIN_OR_SEQUENCE_HOLD".into())}
  previous=field(line,"sha256").ok_or("ENTRY_HASH_HOLD")?.to_string();
 }
 Ok((n,previous,seen))
}
struct Guard{path:PathBuf}
impl Drop for Guard{fn drop(&mut self){let _=fs::remove_file(&self.path);}}
fn lock(path:&Path)->Result<Guard,String>{
 let lock=PathBuf::from(format!("{}.lock",path.display()));
 let mut f=OpenOptions::new().write(true).create_new(true).open(&lock).map_err(|_|"REGISTRY_LOCKED_HOLD")?;
 f.write_all(b"SAPPHON341_LOCK_HOLD\n").map_err(|_|"LOCK_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"LOCK_SYNC_HOLD")?;
 Ok(Guard{path:lock})
}
fn init(registry:&Path,freeze_path:&Path)->Result<String,String>{
 let frozen_hash=frozen(freeze_path)?;let _g=lock(registry)?;
 let line=format!("SAPPHON341REGISTRY|1|freeze_sha256={frozen_hash}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n");
 let mut f=OpenOptions::new().write(true).create_new(true).open(registry).map_err(|_|"REGISTRY_EXISTS_HOLD")?;
 f.write_all(line.as_bytes()).map_err(|_|"INIT_WRITE_HOLD")?;f.sync_all().map_err(|_|"INIT_SYNC_HOLD")?;
 Ok("SAPPHON341|1|registry=INITIALIZED|highwater=0|decision=HOLD|watermark=.dlw".into())
}
fn assess_consume(a:&[String])->Result<String,String>{
 // assess-consume <registry> <fresh_nonce64> <rust340> <freeze340> <frozen_cpC> ... <tipC>
 if a.len()!=23{return Err("ASSESS_ARGS_HOLD".into())}
 let registry=Path::new(&a[2]);let challenge=&a[3];
 if !h64(challenge){return Err("CHALLENGE_FORMAT_HOLD".into())}
 let freeze=Path::new(&a[5]);let frozen_hash=frozen(freeze)?;
 let _g=lock(registry)?;
 let before=read(registry,CAP)?;
 let (n,prev,seen)=parse(&before,&frozen_hash)?;
 if seen.contains(challenge){return Err("CHALLENGE_ALREADY_CONSUMED_HOLD".into())}
 let output=Command::new(&a[4]).arg("assess").args(&a[5..]).output().map_err(|_|"NATIVE340_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("NATIVE340_REJECTED_HOLD".into())}
 let proof=String::from_utf8(output.stdout).map_err(|_|"NATIVE340_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON340|1|assessment=FROZEN_SIGNED_MINORITY_C_SURVIVES_HOLD|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|x|proof.contains(x)){return Err("NATIVE340_BOUNDARY_HOLD".into())}
 if before!=read(registry,CAP)?||frozen_hash!=frozen(freeze)?{return Err("REGISTRY_OR_FREEZE_CHANGED_HOLD".into())}
 let next=n.checked_add(1).ok_or("HIGHWATER_OVERFLOW_HOLD")?;
 let record=entry(next,challenge,&prev,&frozen_hash)?;
 if (before.len()+record.len()) as u64>CAP{return Err("REGISTRY_CAPACITY_HOLD".into())}
 let mut f=OpenOptions::new().append(true).open(registry).map_err(|_|"APPEND_OPEN_HOLD")?;
 f.write_all(record.as_bytes()).map_err(|_|"APPEND_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"APPEND_SYNC_HOLD")?;
 let (confirmed,_,_)=parse(&read(registry,CAP)?,&frozen_hash)?;
 if confirmed!=next{return Err("POSTWRITE_HIGHWATER_HOLD".into())}
 Ok(format!("SAPPHON341|1|consumption=RECORDED_SOURCE_OWNED|highwater={next}|challenge={challenge}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn audit(registry:&Path,freeze:&Path)->Result<String,String>{
 let hash=frozen(freeze)?;let _g=lock(registry)?;
 let (n,head,_) = parse(&read(registry,CAP)?,&hash)?;
 Ok(format!("SAPPHON341|1|audit=LOCAL_CHAIN_VALID|highwater={n}|head={head}|rollback_protection=UNVERIFIED|independent_witnesses=0|admission=DENY|decision=HOLD|watermark=.dlw"))
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("init"),4)=>init(Path::new(&a[2]),Path::new(&a[3])),
 (Some("audit"),4)=>audit(Path::new(&a[2]),Path::new(&a[3])),
 (Some("assess-consume"),23)=>assess_consume(a),
 _=>Err("USAGE init <registry> <freeze340> | audit <registry> <freeze340> | assess-consume <registry> <challenge64> <rust340> <freeze340> <original_cpC> <original_refC> <rust339> <rust338> <rust337> <cpA> <pinA> <dirA> <tipA> <cpB> <pinB> <dirB> <tipB> <cpC> <pinC> <dirC> <tipC>".into())
}}
fn main(){let args:Vec<_>=env::args().collect();match run(&args){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn header(f:&str)->Vec<u8>{format!("SAPPHON341REGISTRY|1|freeze_sha256={f}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n").into_bytes()}
 #[test]fn empty_registry(){let f="a".repeat(64);assert_eq!(parse(&header(&f),&f).unwrap().0,0)}
 #[test]fn duplicate_and_chain(){let f="a".repeat(64);let mut b=header(&f);let prev=sha(&b).unwrap();let c="b".repeat(64);b.extend(entry(1,&c,&prev,&f).unwrap().bytes());assert_eq!(parse(&b,&f).unwrap().0,1);let prev=field(std::str::from_utf8(&b).unwrap().lines().last().unwrap(),"sha256").unwrap().to_string();b.extend(entry(2,&c,&prev,&f).unwrap().bytes());assert!(parse(&b,&f).is_err())}
 #[test]fn tampered_and_truncated(){let f="a".repeat(64);let mut b=header(&f);let prev=sha(&b).unwrap();b.extend(entry(1,&"b".repeat(64),&prev,&f).unwrap().bytes());assert!(parse(&b,&f).is_ok());b.pop();assert!(parse(&b,&f).is_err());b.push(b'\n');b[10]=b'9';assert!(parse(&b,&f).is_err())}
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
}