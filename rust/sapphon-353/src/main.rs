//! SAPPHON-353: signed witness enrollment and source-owned cross-session receipt ledger.
//! Two independently administered custodians are NOT established; always HOLD.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut child=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 child.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(bytes).map_err(|_|"SHA_WRITE_HOLD")?;
 let output=child.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !output.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let value=String::from_utf8(output.stdout).map_err(|_|"SHA_UTF8_HOLD")?.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?.to_string();
 if !h64(&value){return Err("SHA_FORMAT_HOLD".into())}
 Ok(value)
}
fn read(path:&Path,limit:u64)->Result<Vec<u8>,String>{
 let metadata=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !metadata.is_file()||metadata.file_type().is_symlink()||metadata.len()>limit{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut bytes=Vec::new();
 File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut bytes).map_err(|_|"FILE_READ_HOLD")?;
 if bytes.len() as u64>limit{return Err("FILE_CAP_HOLD".into())}
 Ok(bytes)
}
fn field<'a>(line:&'a str,name:&str)->Option<&'a str>{
 line.split('|').find_map(|part|part.strip_prefix(&format!("{name}=")))
}
fn signed(path:&Path,signature:&Path,pubkey:&Path,expected_key:&str)->Result<Vec<u8>,String>{
 if !h64(expected_key){return Err("KEY_PIN_FORMAT_HOLD".into())}
 let kb=read(pubkey,4096)?;
 if sha(&kb)?!=expected_key{return Err("PINNED_KEY_SUBSTITUTED_HOLD".into())}
 let sb=read(signature,128)?;
 if sb.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into())}
 let raw=read(path,2048)?;
 let output=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(pubkey)
  .arg("-rawin").arg("-in").arg(path).arg("-sigfile").arg(signature)
  .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("ED25519_INVALID_HOLD".into())}
 if kb!=read(pubkey,4096)?||sb!=read(signature,128)?||raw!=read(path,2048)?{
  return Err("SIGNED_INPUT_CHANGED_HOLD".into())}
 Ok(raw)
}
fn enrollment(bytes:&[u8],freeze:&str,genesis:&str,authority:&str,witness:&str)->Result<(),String>{
 let t=std::str::from_utf8(bytes).map_err(|_|"ENROLL_UTF8_HOLD")?;
 let expected=format!("SAPPHON353ENROLL|1|authority={authority}|witness={witness}|freeze_sha256={freeze}|genesis_custodian={genesis}|scope=REVOCATION_CHECKPOINTS|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if t!=expected{return Err("ENROLLMENT_SCHEMA_HOLD".into())}
 Ok(())
}
struct Receipt{challenge:String,rotations:u64,anchor:String}
fn receipt(bytes:&[u8],freeze:&str,genesis:&str,witness:&str)->Result<Receipt,String>{
 let t=std::str::from_utf8(bytes).map_err(|_|"RECEIPT_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("RECEIPT_LINES_HOLD".into())}
 let l=t.trim_end_matches('\n');
 let challenge=field(l,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?;
 let number=field(l,"rotations").ok_or("ROTATIONS_MISSING_HOLD")?;
 let rotations=number.parse::<u64>().map_err(|_|"ROTATIONS_INVALID_HOLD")?;
 let anchor=field(l,"anchor_sha256").ok_or("ANCHOR_MISSING_HOLD")?;
 if number!=rotations.to_string()||!h64(challenge)||!h64(anchor){return Err("RECEIPT_FIELDS_HOLD".into())}
 let expected=format!("SAPPHON352WITNESS|1|witness={witness}|challenge={challenge}|rotations={rotations}|anchor_sha256={anchor}|freeze_sha256={freeze}|genesis_custodian={genesis}|custody=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if t!=expected{return Err("RECEIPT_SCHEMA_HOLD".into())}
 Ok(Receipt{challenge:challenge.to_string(),rotations,anchor:anchor.to_string()})
}
struct Context{freeze:String,genesis:String,authority:String,witness:String,enroll:String}
fn header(c:&Context)->String{
 format!("SAPPHON353LOG|1|freeze_sha256={}|genesis_custodian={}|authority={}|witness={}|enrollment_sha256={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n",c.freeze,c.genesis,c.authority,c.witness,c.enroll)
}
fn entry(seq:u64,rotations:u64,challenge:&str,anchor:&str,previous:&str,enroll:&str)->Result<String,String>{
 let body=format!("SAPPHON353|1|sequence={seq}|rotations={rotations}|challenge={challenge}|anchor_sha256={anchor}|previous={previous}|enrollment_sha256={enroll}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
 Ok(format!("{body}|sha256={}\n",sha(body.as_bytes())?))
}
struct State{seq:u64,last_rotations:Option<u64>,head:String,seen:HashSet<String>}
fn parse(raw:&[u8],c:&Context)->Result<State,String>{
 let t=std::str::from_utf8(raw).map_err(|_|"LOG_UTF8_HOLD")?;
 if !t.ends_with('\n'){return Err("LOG_TRUNCATED_HOLD".into())}
 let mut lines=t.lines();
 if lines.next()!=Some(header(c).trim_end()){return Err("LOG_HEADER_REPLACED_HOLD".into())}
 let mut head=sha(header(c).as_bytes())?;
 let mut seq=0u64;let mut last_rotations=None;let mut seen=HashSet::new();
 for l in lines{
  seq=seq.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let n=field(l,"rotations").ok_or("ROTATIONS_MISSING_HOLD")?;
  let rotations=n.parse::<u64>().map_err(|_|"ROTATIONS_INVALID_HOLD")?;
  let challenge=field(l,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?;
  let anchor=field(l,"anchor_sha256").ok_or("ANCHOR_MISSING_HOLD")?;
  if n!=rotations.to_string()||!h64(challenge)||!h64(anchor)||
    !seen.insert(challenge.to_string())||
    last_rotations.is_some_and(|prior|rotations<=prior){
    return Err("CROSS_SESSION_REPLAY_OR_REGRESSION_HOLD".into())}
  if format!("{l}\n")!=entry(seq,rotations,challenge,anchor,&head,&c.enroll)?{
   return Err("LOG_ANCESTRY_HOLD".into())}
  head=field(l,"sha256").ok_or("ENTRY_HASH_MISSING_HOLD")?.to_string();
  last_rotations=Some(rotations);
 }
 Ok(State{seq,last_rotations,head,seen})
}
struct Lock(PathBuf);
impl Drop for Lock{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn lock(path:&Path)->Result<Lock,String>{
 let name=PathBuf::from(format!("{}.lock",path.display()));
 let mut f=OpenOptions::new().write(true).create_new(true).open(&name).map_err(|_|"LOG_LOCKED_HOLD")?;
 f.write_all(b"SAPPHON353_LOCK\n").map_err(|_|"LOCK_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"LOCK_SYNC_HOLD")?;
 Ok(Lock(name))
}
fn context(a:&[String])->Result<Context,String>{
 let c=Context{freeze:a[3].clone(),genesis:a[4].clone(),authority:a[5].clone(),witness:a[6].clone(),enroll:a[7].clone()};
 if ![&c.freeze,&c.genesis,&c.authority,&c.witness,&c.enroll].iter().all(|s|h64(s))||c.authority==c.witness{return Err("CONTEXT_KEYS_HOLD".into())}
 Ok(c)
}
fn init(a:&[String])->Result<String,String>{
 let c=context(a)?;
 let path=Path::new(&a[2]);let _l=lock(path)?;
 let mut f=OpenOptions::new().write(true).create_new(true).open(path).map_err(|_|"LOG_ALREADY_EXISTS_HOLD")?;
 f.write_all(header(&c).as_bytes()).map_err(|_|"LOG_INIT_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"LOG_INIT_SYNC_HOLD")?;
 Ok("SAPPHON353|1|log=INITIALIZED|sessions=0|custody=UNVERIFIED|admission=DENY|decision=HOLD|watermark=.dlw".into())
}
fn audit(a:&[String])->Result<String,String>{
 let c=context(a)?;let path=Path::new(&a[2]);let _l=lock(path)?;
 let s=parse(&read(path,CAP)?,&c)?;
 Ok(format!("SAPPHON353|1|audit=SOURCE_OWNED_CHAIN_VALID|sessions={}|last_rotations={}|head={}|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",s.seq,s.last_rotations.map_or("NONE".to_string(),|v|v.to_string()),s.head))
}
fn record(a:&[String])->Result<String,String>{
 // record <log> <freeze> <genesis> <authority> <witness> <enrollsha>
 //        <enroll> <enrollsig> <authoritypub> <receipt> <receiptsig> <witnesspub>
 //        <registry350> <anchor351> <rust351> <revoked_identity>
 if a.len()!=18{return Err("RECORD_ARGS_HOLD".into())}
 let c=context(a)?;let path=Path::new(&a[2]);let _l=lock(path)?;
 let before=read(path,CAP)?;let s=parse(&before,&c)?;
 let en=signed(Path::new(&a[8]),Path::new(&a[9]),Path::new(&a[10]),&c.authority)?;
 if sha(&en)?!=c.enroll{return Err("PINNED_ENROLLMENT_REPLACED_HOLD".into())}
 enrollment(&en,&c.freeze,&c.genesis,&c.authority,&c.witness)?;
 let rb=signed(Path::new(&a[11]),Path::new(&a[12]),Path::new(&a[13]),&c.witness)?;
 let r=receipt(&rb,&c.freeze,&c.genesis,&c.witness)?;
 if s.seen.contains(&r.challenge)||s.last_rotations.is_some_and(|n|r.rotations<=n){return Err("SESSION_REPLAY_HOLD".into())}
 let anchor=read(Path::new(&a[15]),2048)?;
 if sha(&anchor)?!=r.anchor{return Err("ANCHOR_DIGEST_MISMATCH_HOLD".into())}
 let o=Command::new(&a[16]).arg("verify").args([&a[14],&a[15],&r.anchor,&a[17]]).output().map_err(|_|"NATIVE351_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE351_REJECTED_HOLD".into())}
 let proof=String::from_utf8(o.stdout).map_err(|_|"NATIVE351_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON351|1|comparison=PINNED_REVOCATION_PREFIX_MATCH_HOLD|")||
  !proof.contains(&format!("|pinned_rotations={}|",r.rotations))||
  !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|p|proof.contains(p)){
  return Err("NATIVE351_BOUNDARY_HOLD".into())}
 if before!=read(path,CAP)?||anchor!=read(Path::new(&a[15]),2048)?||
  en!=read(Path::new(&a[8]),2048)?||rb!=read(Path::new(&a[11]),2048)?{
  return Err("EVIDENCE_CHANGED_HOLD".into())}
 let n=s.seq.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
 let line=entry(n,r.rotations,&r.challenge,&r.anchor,&s.head,&c.enroll)?;
 if (before.len()+line.len()) as u64>CAP{return Err("LOG_CAPACITY_HOLD".into())}
 let mut f=OpenOptions::new().append(true).open(path).map_err(|_|"LOG_APPEND_OPEN_HOLD")?;
 f.write_all(line.as_bytes()).map_err(|_|"LOG_APPEND_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"LOG_APPEND_SYNC_HOLD")?;
 let after=parse(&read(path,CAP)?,&c)?;
 if after.seq!=n{return Err("POSTWRITE_HOLD".into())}
 Ok(format!("SAPPHON353|1|receipt=RECORDED_SOURCE_OWNED|sessions={n}|rotations={}|challenge={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",r.rotations,r.challenge))
}
fn run(a:&[String])->Result<String,String>{
 match(a.get(1).map(String::as_str),a.len()){
  (Some("init"),8)=>init(a),
  (Some("audit"),8)=>audit(a),
  (Some("record"),18)=>record(a),
  _=>Err("USAGE init|audit <log> <freeze64> <genesis64> <authority_pubkey_sha64> <witness_pubkey_sha64> <enrollment_sha64> | record <log> <freeze64> <genesis64> <authority_pubkey_sha64> <witness_pubkey_sha64> <enrollment_sha64> <enrollment> <enrollment_signature> <authority_pubkey> <receipt352> <receipt_signature> <witness_pubkey> <registry350> <anchor351> <rust351> <historically_revoked_key64>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn c()->Context{Context{freeze:"a".repeat(64),genesis:"b".repeat(64),authority:"c".repeat(64),witness:"d".repeat(64),enroll:"e".repeat(64)}}
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn replay_and_monotonicity(){let c=c();let mut b=header(&c).into_bytes();let h=sha(&b).unwrap();b.extend(entry(1,2,&"f".repeat(64),&"0".repeat(64),&h,&c.enroll).unwrap().bytes());let s=parse(&b,&c).unwrap();assert_eq!(s.seq,1);b.extend(entry(2,2,&"1".repeat(64),&"2".repeat(64),&s.head,&c.enroll).unwrap().bytes());assert!(parse(&b,&c).is_err())}
 #[test]fn altered_line(){let c=c();let mut b=header(&c).into_bytes();let h=sha(&b).unwrap();b.extend(entry(1,2,&"f".repeat(64),&"0".repeat(64),&h,&c.enroll).unwrap().bytes());assert!(parse(&b,&c).is_ok());b.pop();assert!(parse(&b,&c).is_err())}
}
