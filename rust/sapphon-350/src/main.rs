//! SAPPHON-350: source-owned cumulative identity rotation and revocation ledger.
//! Reject resurrected keys, repeated transitions, and non-monotonic ancestry.
//! Independent historical custody, quorum, admission, recovery: HOLD.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into())}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut b=vec![];File::open(p).map_err(|_|"OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"READ_HOLD")?;
 if b.len() as u64>cap{return Err("READ_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{s.split('|').find_map(|x|x.strip_prefix(&format!("{k}=")))}
fn header(freeze:&str,genesis:&str)->String{
 format!("SAPPHON350REGISTRY|1|freeze_sha256={freeze}|genesis_custodian={genesis}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n")
}
fn entry(n:u64,old:&str,new:&str,old_seq:u64,new_seq:u64,rot:&str,prev:&str,freeze:&str)->Result<String,String>{
 let body=format!("SAPPHON350|1|sequence={n}|old_custodian={old}|new_custodian={new}|old_highwater={old_seq}|new_highwater={new_seq}|rotation_sha256={rot}|previous={prev}|freeze_sha256={freeze}|old_status=REVOKED_FOR_SUCCESSOR|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
 Ok(format!("{body}|sha256={}\n",sha(body.as_bytes())?))
}
struct State{n:u64,active:String,highwater:Option<u64>,head:String,used:HashSet<String>,rotations:HashSet<String>}
fn parse(raw:&[u8],freeze:&str,genesis:&str)->Result<State,String>{
 if !h64(freeze)||!h64(genesis){return Err("CONTEXT_INVALID_HOLD".into())}
 let t=std::str::from_utf8(raw).map_err(|_|"REGISTRY_UTF8_HOLD")?;
 if !t.ends_with('\n'){return Err("REGISTRY_TRUNCATED_HOLD".into())}
 let mut lines=t.lines();
 if lines.next()!=Some(header(freeze,genesis).trim_end()){return Err("REGISTRY_HEADER_HOLD".into())}
 let mut head=sha(header(freeze,genesis).as_bytes())?;
 let mut active=genesis.to_owned();let mut used=HashSet::new();used.insert(active.clone());
 let mut rotations=HashSet::new();let mut highwater=None;let mut n=0u64;
 for l in lines{
  n=n.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let old=field(l,"old_custodian").ok_or("OLD_KEY_MISSING_HOLD")?;
  let new=field(l,"new_custodian").ok_or("NEW_KEY_MISSING_HOLD")?;
  let a=field(l,"old_highwater").ok_or("OLD_SEQ_MISSING_HOLD")?;
  let b=field(l,"new_highwater").ok_or("NEW_SEQ_MISSING_HOLD")?;
  let old_seq=a.parse::<u64>().map_err(|_|"OLD_SEQ_FORMAT_HOLD")?;
  let new_seq=b.parse::<u64>().map_err(|_|"NEW_SEQ_FORMAT_HOLD")?;
  let rotation=field(l,"rotation_sha256").ok_or("ROTATION_MISSING_HOLD")?;
  if a!=old_seq.to_string()||b!=new_seq.to_string()||!h64(old)||!h64(new)||!h64(rotation)||
   old!=active||used.contains(new)||!rotations.insert(rotation.to_owned())||new_seq<=old_seq||
   highwater.is_some_and(|v|old_seq<v){
    return Err("REVOKED_REPLAY_OR_NONMONOTONIC_HOLD".into())
  }
  let expected=entry(n,old,new,old_seq,new_seq,rotation,&head,freeze)?;
  if format!("{l}\n")!=expected{return Err("REGISTRY_ANCESTRY_HOLD".into())}
  head=field(l,"sha256").ok_or("ENTRY_HASH_HOLD")?.to_owned();
  used.insert(new.to_owned());active=new.to_owned();highwater=Some(new_seq);
 }
 Ok(State{n,active,highwater,head,used,rotations})
}
fn rotation(raw:&[u8],freeze:&str)->Result<(String,String,u64,u64),String>{
 let t=std::str::from_utf8(raw).map_err(|_|"ROTATION_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("ROTATION_LINES_HOLD".into())}
 let l=t.trim_end_matches('\n');
 let old=field(l,"old_custodian").ok_or("OLD_ROTATION_KEY_HOLD")?;
 let new=field(l,"new_custodian").ok_or("NEW_ROTATION_KEY_HOLD")?;
 let oldc=field(l,"old_challenge").ok_or("OLD_CHALLENGE_HOLD")?;
 let newc=field(l,"new_challenge").ok_or("NEW_CHALLENGE_HOLD")?;
 let oa=field(l,"old_anchor_sha256").ok_or("OLD_ANCHOR_HOLD")?;
 let na=field(l,"new_anchor_sha256").ok_or("NEW_ANCHOR_HOLD")?;
 let x=field(l,"old_sequence").ok_or("OLD_SEQUENCE_HOLD")?;
 let y=field(l,"new_sequence").ok_or("NEW_SEQUENCE_HOLD")?;
 let a=x.parse::<u64>().map_err(|_|"OLD_SEQUENCE_FORMAT_HOLD")?;
 let b=y.parse::<u64>().map_err(|_|"NEW_SEQUENCE_FORMAT_HOLD")?;
 if ![old,new,oldc,newc,oa,na].iter().all(|v|h64(v))||x!=a.to_string()||y!=b.to_string(){return Err("ROTATION_FIELDS_HOLD".into())}
 let canonical=format!("SAPPHON349ROTATE|1|old_custodian={old}|new_custodian={new}|old_challenge={oldc}|new_challenge={newc}|old_sequence={a}|new_sequence={b}|old_anchor_sha256={oa}|new_anchor_sha256={na}|freeze_sha256={freeze}|old_status=REVOKED_FOR_SUCCESSOR|new_status=CHALLENGE_BOUND|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if t!=canonical{return Err("ROTATION_SCHEMA_HOLD".into())}
 Ok((old.to_owned(),new.to_owned(),a,b))
}
struct Lock(PathBuf);
impl Drop for Lock{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn lock(p:&Path)->Result<Lock,String>{
 let l=PathBuf::from(format!("{}.lock",p.display()));
 let mut f=OpenOptions::new().write(true).create_new(true).open(&l).map_err(|_|"REGISTRY_LOCKED_HOLD")?;
 f.write_all(b"SAPPHON350_LOCK\n").map_err(|_|"LOCK_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"LOCK_SYNC_HOLD")?;Ok(Lock(l))
}
fn init(p:&Path,freeze:&str,genesis:&str)->Result<String,String>{
 if !h64(freeze)||!h64(genesis){return Err("GENESIS_FORMAT_HOLD".into())}
 let _l=lock(p)?;
 let mut f=OpenOptions::new().write(true).create_new(true).open(p).map_err(|_|"REGISTRY_ALREADY_EXISTS_HOLD")?;
 f.write_all(header(freeze,genesis).as_bytes()).map_err(|_|"REGISTRY_INIT_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"REGISTRY_INIT_SYNC_HOLD")?;
 Ok("SAPPHON350|1|registry=INITIALIZED|rotations=0|custody=UNVERIFIED|decision=HOLD|watermark=.dlw".into())
}
fn audit(p:&Path,freeze:&str,genesis:&str)->Result<String,String>{
 let _l=lock(p)?;let s=parse(&read(p,CAP)?,freeze,genesis)?;
 Ok(format!("SAPPHON350|1|audit=SOURCE_OWNED_ROTATION_CHAIN_VALID|rotations={}|active_custodian={}|highwater={}|head={}|custody=UNVERIFIED|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",s.n,s.active,s.highwater.map_or("NONE".into(),|n|n.to_string()),s.head))
}
fn append(a:&[String])->Result<String,String>{
 // append <registry350> <freeze64> <genesis64> <rust349> <19 arguments for rust349>
 if a.len()!=25{return Err("APPEND_ARGUMENTS_HOLD".into())}
 let p=Path::new(&a[2]);let freeze=&a[3];let genesis=&a[4];
 let _l=lock(p)?;let before=read(p,CAP)?;let s=parse(&before,freeze,genesis)?;
 let rb=read(Path::new(&a[20]),2048)?;
 let (old,new,old_seq,new_seq)=rotation(&rb,freeze)?;
 let digest=sha(&rb)?;
 if digest!=a[23]||s.active!=old||s.used.contains(&new)||s.rotations.contains(&digest)||
  s.highwater.is_some_and(|v|old_seq<v){return Err("REVOKED_OR_REPLAYED_ROTATION_HOLD".into())}
 // The 349 CLI requires its own verify command plus the exact original 19 arguments.
 let o=Command::new(&a[5]).arg("verify").args(&a[6..25]).output().map_err(|_|"NATIVE349_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE349_REJECTED_HOLD".into())}
 let proof=String::from_utf8(o.stdout).map_err(|_|"NATIVE349_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON349|1|rotation=DUAL_SIGNED_CONTINUITY_HOLD|")||
 !proof.contains(&format!("|old_sequence={old_seq}|new_sequence={new_seq}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|k|proof.contains(k)){return Err("NATIVE349_SECURITY_BOUNDARY_HOLD".into())}
 if before!=read(p,CAP)?||rb!=read(Path::new(&a[20]),2048)?{return Err("REGISTRY_OR_ROTATION_CHANGED_HOLD".into())}
 let n=s.n.checked_add(1).ok_or("HIGHWATER_OVERFLOW_HOLD")?;
 let line=entry(n,&old,&new,old_seq,new_seq,&digest,&s.head,freeze)?;
 if (before.len()+line.len()) as u64>CAP{return Err("REGISTRY_CAPACITY_HOLD".into())}
 let mut f=OpenOptions::new().append(true).open(p).map_err(|_|"APPEND_OPEN_HOLD")?;
 f.write_all(line.as_bytes()).map_err(|_|"APPEND_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"APPEND_SYNC_HOLD")?;
 let after=parse(&read(p,CAP)?,freeze,genesis)?;
 if after.n!=n||after.active!=new{return Err("POSTWRITE_VALIDATION_HOLD".into())}
 Ok(format!("SAPPHON350|1|rotation=RECORDED_SOURCE_OWNED|rotations={n}|active_custodian={new}|highwater={new_seq}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("init"),5)=>init(Path::new(&a[2]),&a[3],&a[4]),
 (Some("audit"),5)=>audit(Path::new(&a[2]),&a[3],&a[4]),
 (Some("append"),25)=>append(a),
 _=>Err("USAGE init <registry> <freeze64> <genesis64> | audit <registry> <freeze64> <genesis64> | append <registry> <freeze64> <genesis64> <rust349> <rust348> <journal346> <old_anchor347> <old_delivery348> <old_sig> <old_pubkey> <old_pin64> <old_challenge64> <new_anchor347> <new_delivery348> <new_sig> <new_pubkey> <new_pin64> <new_challenge64> <rotation349> <old_rotation_sig> <new_rotation_sig> <rotation_sha256> <rust347>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(t)=>println!("{t}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn no_resurrection(){let f="a".repeat(64);let g="b".repeat(64);let a="c".repeat(64);let b="d".repeat(64);let mut ledger=header(&f,&g).into_bytes();let s=parse(&ledger,&f,&g).unwrap();ledger.extend(entry(1,&g,&a,1,2,&"e".repeat(64),&s.head,&f).unwrap().bytes());let s=parse(&ledger,&f,&g).unwrap();ledger.extend(entry(2,&a,&g,2,3,&"f".repeat(64),&s.head,&f).unwrap().bytes());assert!(parse(&ledger,&f,&g).is_err());let _=b;}
 #[test]fn refuse_duplicate_rotation(){let f="a".repeat(64);let g="b".repeat(64);let a="c".repeat(64);let b="d".repeat(64);let mut ledger=header(&f,&g).into_bytes();let s=parse(&ledger,&f,&g).unwrap();ledger.extend(entry(1,&g,&a,1,2,&"e".repeat(64),&s.head,&f).unwrap().bytes());let s=parse(&ledger,&f,&g).unwrap();ledger.extend(entry(2,&a,&b,2,3,&"e".repeat(64),&s.head,&f).unwrap().bytes());assert!(parse(&ledger,&f,&g).is_err())}
 #[test]fn reject_truncation(){let f="a".repeat(64);let g="b".repeat(64);let mut b=header(&f,&g).into_bytes();b.pop();assert!(parse(&b,&f,&g).is_err())}
}