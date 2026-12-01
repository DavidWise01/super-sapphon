//! SAPPHON-351: fixed-outside-pin revocation highwater qualification.
//! No independent custodian is contacted; results remain admission=DENY and decision=HOLD.
use std::{collections::HashSet,env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
const LIMIT:u64=8*1024*1024;
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into())}Ok(h.to_string())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(line:&'a str,name:&str)->Option<&'a str>{
 line.split('|').find_map(|part|part.strip_prefix(&format!("{name}=")))
}
struct Ledger {freeze:String, genesis:String, heads:Vec<String>, active:Vec<String>, revoked:Vec<HashSet<String>>}
fn parse(raw:&[u8])->Result<Ledger,String>{
 let text=std::str::from_utf8(raw).map_err(|_|"LEDGER_UTF8_HOLD")?;
 if !text.ends_with('\n'){return Err("LEDGER_TRUNCATED_HOLD".into())}
 let mut lines=text.lines();
 let first=lines.next().ok_or("LEDGER_EMPTY_HOLD")?;
 let freeze=field(first,"freeze_sha256").ok_or("FREEZE_MISSING_HOLD")?.to_string();
 let genesis=field(first,"genesis_custodian").ok_or("GENESIS_MISSING_HOLD")?.to_string();
 if !h64(&freeze)||!h64(&genesis)||
 first!=format!("SAPPHON350REGISTRY|1|freeze_sha256={freeze}|genesis_custodian={genesis}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw"){return Err("LEDGER_HEADER_HOLD".into())}
 let mut previous=sha(format!("{first}\n").as_bytes())?;
 let mut active=genesis.clone();
 let mut highwater:Option<u64>=None;
 let mut used=HashSet::new();used.insert(genesis.clone());
 let mut revocations=HashSet::new();let mut rotations=HashSet::new();
 let mut heads=vec![previous.clone()];let mut actives=vec![genesis.clone()];let mut revoked=vec![revocations.clone()];
 for (index,line) in lines.enumerate(){
  let n=u64::try_from(index).map_err(|_|"SEQ_OVERFLOW_HOLD")?.checked_add(1).ok_or("SEQ_OVERFLOW_HOLD")?;
  let old=field(line,"old_custodian").ok_or("OLD_MISSING_HOLD")?;
  let new=field(line,"new_custodian").ok_or("NEW_MISSING_HOLD")?;
  let a=field(line,"old_highwater").ok_or("OLD_HIGHWATER_MISSING_HOLD")?;
  let b=field(line,"new_highwater").ok_or("NEW_HIGHWATER_MISSING_HOLD")?;
  let oldwater=a.parse::<u64>().map_err(|_|"OLD_WATER_INVALID_HOLD")?;
  let newwater=b.parse::<u64>().map_err(|_|"NEW_WATER_INVALID_HOLD")?;
  let rotation=field(line,"rotation_sha256").ok_or("ROTATION_MISSING_HOLD")?;
  if a!=oldwater.to_string()||b!=newwater.to_string()||
   !h64(old)||!h64(new)||!h64(rotation)||old!=active||used.contains(new)||
   !rotations.insert(rotation.to_string())||newwater<=oldwater||
   highwater.is_some_and(|w|oldwater<w){return Err("REVOKED_RESURRECTION_OR_SEQUENCE_HOLD".into())}
  let body=format!("SAPPHON350|1|sequence={n}|old_custodian={old}|new_custodian={new}|old_highwater={oldwater}|new_highwater={newwater}|rotation_sha256={rotation}|previous={previous}|freeze_sha256={freeze}|old_status=REVOKED_FOR_SUCCESSOR|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
  let digest=sha(body.as_bytes())?;
  if line!=format!("{body}|sha256={digest}"){return Err("LEDGER_ANCESTRY_HOLD".into())}
  revocations.insert(old.to_string());used.insert(new.to_string());active=new.to_string();
  highwater=Some(newwater);previous=digest;
  heads.push(previous.clone());actives.push(active.clone());revoked.push(revocations.clone());
 }
 Ok(Ledger{freeze,genesis,heads,active:actives,revoked})
}
fn anchor(n:usize,ledger:&Ledger)->Result<String,String>{
 let head=ledger.heads.get(n).ok_or("ANCHOR_INDEX_HOLD")?;
 let active=ledger.active.get(n).ok_or("ANCHOR_ACTIVE_HOLD")?;
 let body=format!("SAPPHON351ANCHOR|1|rotations={n}|head={head}|active_custodian={active}|freeze_sha256={}|genesis_custodian={}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",ledger.freeze,ledger.genesis);
 Ok(format!("{body}ANCHOR_SHA256|{}\n",sha(body.as_bytes())?))
}
fn capture(ledger:&Path)->Result<String,String>{
 let l=parse(&read(ledger,LIMIT)?)?;
 let n=l.heads.len()-1;
 let receipt=anchor(n,&l)?;
 Ok(format!("{receipt}OUTSIDE_SHA256|{}",sha(receipt.as_bytes())?))
}
fn verify(ledger:&Path,receipt:&Path,outside:&str,revoked_identity:&str)->Result<String,String>{
 if !h64(outside)||!h64(revoked_identity){return Err("EXTERNAL_PIN_OR_KEY_FORMAT_HOLD".into())}
 let original=read(receipt,2048)?;
 if sha(&original)?!=outside{return Err("EXTERNAL_ANCHOR_PIN_MISMATCH_HOLD".into())}
 let t=std::str::from_utf8(&original).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("ANCHOR_LINES_HOLD".into())}
 let line=t.lines().next().ok_or("ANCHOR_EMPTY_HOLD")?;
 let n=field(line,"rotations").ok_or("ANCHOR_ROTATIONS_HOLD")?.parse::<usize>().map_err(|_|"ANCHOR_INDEX_FORMAT_HOLD")?;
 let data=read(ledger,LIMIT)?;let l=parse(&data)?;
 if original!=anchor(n,&l)?.as_bytes(){return Err("ANCHOR_PREFIX_REPLACED_OR_ROLLED_BACK_HOLD".into())}
 if !l.revoked[n].contains(revoked_identity){return Err("NOT_HISTORICALLY_REVOKED_AT_PIN_HOLD".into())}
 if l.active.last().map(String::as_str)==Some(revoked_identity){return Err("REVOKED_IDENTITY_RESURRECTED_HOLD".into())}
 if data!=read(ledger,LIMIT)?||original!=read(receipt,2048)?{return Err("SOURCE_CHANGED_DURING_COMPARE_HOLD".into())}
 Ok(format!("SAPPHON351|1|comparison=PINNED_REVOCATION_PREFIX_MATCH_HOLD|pinned_rotations={n}|current_rotations={}|revoked_identity=HISTORICALLY_REVOKED|external_pin=CALLER_SUPPLIED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",l.heads.len()-1))
}
fn run(a:&[String])->Result<String,String>{
 match(a.get(1).map(String::as_str),a.len()){
  (Some("capture"),3)=>capture(Path::new(&a[2])),
  (Some("verify"),6)=>verify(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5]),
  _=>Err("USAGE capture <registry350> | verify <registry350> <anchor351> <outside_sha256> <historically_revoked_custodian_sha256>".into())
 }
}
fn main(){let args:Vec<_>=env::args().collect();match run(&args){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn genesis()->String{format!("SAPPHON350REGISTRY|1|freeze_sha256={}|genesis_custodian={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64))}
 fn appended(s:&str,old:&str,new:&str,n:u64,oldwater:u64,newwater:u64)->String{
  let l=parse(s.as_bytes()).unwrap();
  let body=format!("SAPPHON350|1|sequence={n}|old_custodian={old}|new_custodian={new}|old_highwater={oldwater}|new_highwater={newwater}|rotation_sha256={}|previous={}|freeze_sha256={}|old_status=REVOKED_FOR_SUCCESSOR|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw","e".repeat(63)+&n.to_string(),l.heads.last().unwrap(),l.freeze);
  format!("{s}{body}|sha256={}\n",sha(body.as_bytes()).unwrap())
 }
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn linked_chain_and_revocation(){let g=genesis();let a=appended(&g,&"b".repeat(64),&"c".repeat(64),1,1,2);let p=parse(a.as_bytes()).unwrap();assert_eq!(p.heads.len(),2);assert!(p.revoked[1].contains(&"b".repeat(64)));let anchor=anchor(1,&p).unwrap();assert_eq!(anchor.lines().count(),2)}
 #[test]fn resurrected_identity_rejected(){let g=genesis();let a=appended(&g,&"b".repeat(64),&"c".repeat(64),1,1,2);let b=appended(&a,&"c".repeat(64),&"b".repeat(64),2,2,3);assert!(parse(b.as_bytes()).is_err())}
 #[test]fn missing_newline_rejected(){let mut g=genesis().into_bytes();g.pop();assert!(parse(&g).is_err())}
}