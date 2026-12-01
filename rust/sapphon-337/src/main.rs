//! SAPPHON-337: Ed25519 signed challenge bound to frozen dual SAPPHON-336
//! issuer + signed-minority highwater, with persistent replay rejection.
//! Source-owned identity, ancestry and locally retained trust pins: HOLD.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{Command,Stdio,exit}};
unsafe extern "C"{fn flock(fd:i32,op:i32)->i32;}
struct Lock(File);
impl Lock{
 fn take(dir:&Path)->Result<Self,String>{
  if !dir.is_dir(){return Err("REGISTRY_MISSING_HOLD".into());}
  let path=dir.join("dual-history-challenges-337.lock");
  if path.symlink_metadata().is_ok_and(|m|m.file_type().is_symlink()){return Err("LOCK_SYMLINK_HOLD".into());}
  let file=OpenOptions::new().read(true).write(true).create(true).open(path).map_err(|_|"LOCK_OPEN_HOLD")?;
  if unsafe{flock(file.as_raw_fd(),2)}!=0{return Err("LOCK_FAILED_HOLD".into());}
  Ok(Self(file))
 }
}
impl Drop for Lock{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(data:&[u8])->Result<String,String>{
 let mut c=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 c.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(data).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=c.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let d=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(d){return Err("SHA_FORMAT_HOLD".into());}Ok(d.into())
}
fn read(p:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(max+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>max{return Err("FILE_RACE_HOLD".into());}Ok(b)
}
fn field<'a>(s:&'a str,key:&str)->Option<&'a str>{
 let k=format!("{key}=");s.split('|').find_map(|x|x.strip_prefix(&k))
}
struct Ledger{rows:usize,head:String,nonces:Vec<String>,cp:Option<String>}
fn ledger(reg:&Path)->Result<Ledger,String>{
 let path=reg.join("dual-history-challenges-337.log");
 let mut state=Ledger{rows:0,head:"0".repeat(64),nonces:vec![],cp:None};
 if !path.exists(){return Ok(state);}
 let data=read(&path,1048576)?;
 if data.is_empty()||!data.ends_with(b"\n"){return Err("SIGNED_LEDGER_TRUNCATED_HOLD".into());}
 let t=String::from_utf8(data).map_err(|_|"SIGNED_LEDGER_UTF8_HOLD")?;
 for line in t.lines(){
  if state.rows>=1024{return Err("SIGNED_LEDGER_CAPACITY_HOLD".into());}
  let p:Vec<&str>=line.split('|').collect();
  if p.len()!=8||p[0]!="SAPPHON337"||p[1]!="1"||p[2]!=(state.rows+1).to_string()||
  !p[3..].iter().all(|x|h64(x))||p[6]!=state.head||
  hash(p[..7].join("|").as_bytes())?!=p[7]||
  state.nonces.iter().any(|n|n==p[3])||
  state.cp.as_ref().is_some_and(|v|v!=p[4]){
   return Err("SIGNED_LEDGER_CHAIN_REPLAY_OR_PIN_CONFLICT_HOLD".into());
  }
  if state.cp.is_none(){state.cp=Some(p[4].into());}
  state.rows+=1;state.head=p[7].into();state.nonces.push(p[3].into());
 }
 Ok(state)
}
fn anchor(l:&Ledger)->Result<String,String>{
 let cp=l.cp.clone().unwrap_or_else(||"0".repeat(64));
 let body=format!("SAPPHON337ANCHOR|1|rows={}|head={}|original_dual_checkpoint_sha256={cp}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",l.rows,l.head);
 Ok(format!("{body}ANCHOR_SHA256|{}\n",hash(body.as_bytes())?))
}
fn challenge(pubkey:&Path,cp:&Path,expected:&str,nonce:&str)->Result<String,String>{
 if !h64(expected)||!h64(nonce){return Err("EXPECTED_OR_NONCE_FORMAT_HOLD".into());}
 let key=hash(&read(pubkey,8192)?)?;let dual=hash(&read(cp,2048)?)?;
 let body=format!("SAPPHON337CHALLENGE|1|nonce={nonce}|expected_head={expected}|issuer_key_sha256={key}|frozen_dual_highwater_sha256={dual}|issuer_independence=UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 Ok(format!("{body}CHALLENGE_SHA256|{}\n",hash(body.as_bytes())?))
}
fn signed(pubkey:&Path,message:&Path,signature:&Path)->Result<(),String>{
 if read(signature,64)?.len()!=64{return Err("SIGNATURE_SIZE_HOLD".into());}
 let out=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"])
  .arg(pubkey).arg("-in").arg(message).arg("-sigfile").arg(signature)
  .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("ISSUER_ED25519_SIGNATURE_INVALID_HOLD".into());}Ok(())
}
fn verify_ancestry(a:&[String])->Result<(),String>{
 // 11 rust336, 12 cp327, 13 rust327, 14 rust315, 15 issuer-reg, 16 issuer-tip,
 // 17 rust334, 18 minority-reg, 19 minority-tip
 let cp=String::from_utf8(read(Path::new(&a[6]),2048)?).map_err(|_|"DUAL_CP_UTF8_HOLD")?;
 let first=cp.lines().next().ok_or("DUAL_CP_EMPTY_HOLD")?;
 if !first.starts_with("SAPPHON336CHECKPOINT|1|")||!cp.ends_with('\n')||
  cp.lines().count()!=2{return Err("DUAL_CP_SCHEMA_HOLD".into());}
 let session=field(first,"session_challenge").ok_or("DUAL_CP_SESSION_HOLD")?;
 if !h64(session){return Err("DUAL_CP_SESSION_FORMAT_HOLD".into());}
 let out=Command::new(&a[11]).arg("verify").arg(&a[6]).arg(&a[13]).arg(&a[12])
  .arg(&a[14]).arg(&a[15]).arg(&a[16]).arg(&a[17]).arg(&a[18]).arg(&a[19]).arg(session)
  .output().map_err(|_|"NATIVE336_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE336_FROZEN_DUAL_ANCESTRY_REJECTED_HOLD".into());}
 let t=String::from_utf8(out.stdout).map_err(|_|"NATIVE336_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.starts_with("SAPPHON336|1|verification=DUAL_HISTORICAL_HIGHWATER_HOLD|")||
 !["|independently_authenticated_references=0|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|t.contains(x)){
  return Err("NATIVE336_SECURITY_FIELDS_HOLD".into());
 }
 let auth=Command::new(&a[14]).arg("authorize").arg(&a[15]).arg(&a[4]).arg(&a[16])
  .output().map_err(|_|"NATIVE315_UNAVAILABLE_HOLD")?;
 if !auth.status.success(){return Err("ISSUER_RETIRED_OR_STALE_ANCHOR_HOLD".into());}
 let t=String::from_utf8(auth.stdout).map_err(|_|"NATIVE315_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.starts_with("SAPPHON315|1|key_status=CURRENT_SOURCE_OWNED_ONLY|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|t.contains(x)){
  return Err("ISSUER_AUTHORIZATION_SECURITY_HOLD".into());
 }
 Ok(())
}
fn consume(a:&[String])->Result<String,String>{
 let registry=Path::new(&a[2]);let _lock=Lock::take(registry)?;let state=ledger(registry)?;
 if !h64(&a[3])||a[3]!=state.head{return Err("EXPECTED_SIGNED_CHALLENGE_HEAD_STALE_HOLD".into());}
 if !h64(&a[8]){return Err("CHALLENGE_NONCE_FORMAT_HOLD".into());}
 if state.nonces.iter().any(|v|v==&a[8]){return Err("SIGNED_CHALLENGE_NONCE_REPLAY_HOLD".into());}
 if state.rows>=1024{return Err("SIGNED_CHALLENGE_CAPACITY_HOLD".into());}
 let pubhash=hash(&read(Path::new(&a[4]),8192)?)?;
 let dualhash=hash(&read(Path::new(&a[6]),2048)?)?;
 if !h64(&a[5])||a[5]!=pubhash{return Err("ISSUER_KEY_PIN_REPLACED_HOLD".into());}
 if !h64(&a[7])||a[7]!=dualhash{return Err("ORIGINAL_DUAL_CP_PIN_REPLACED_HOLD".into());}
 if state.cp.as_ref().is_some_and(|c|c!=&dualhash){
  return Err("SIGNED_CHALLENGE_FROZEN_ANCESTRY_SWITCH_HOLD".into());
 }
 if read(Path::new(&a[9]),2048)?!=challenge(Path::new(&a[4]),Path::new(&a[6]),&a[3],&a[8])?.as_bytes(){
  return Err("SIGNED_CHALLENGE_BYTES_CHANGED_HOLD".into());
 }
 signed(Path::new(&a[4]),Path::new(&a[9]),Path::new(&a[10]))?;
 verify_ancestry(a)?;
 if hash(&read(Path::new(&a[6]),2048)?)?!=dualhash||
 hash(&read(Path::new(&a[4]),8192)?)?!=pubhash{return Err("REFERENCE_CHANGED_DURING_VERIFY_HOLD".into());}
 let body=format!("SAPPHON337|1|{}|{}|{}|{}|{}",state.rows+1,a[8],dualhash,pubhash,state.head);
 let line=format!("{body}|{}\n",hash(body.as_bytes())?);
 let path=registry.join("dual-history-challenges-337.log");
 let mut file=if state.rows==0{
  OpenOptions::new().create_new(true).write(true).open(path).map_err(|_|"LEDGER_CREATE_COLLISION_HOLD")?
 }else{
  OpenOptions::new().append(true).open(path).map_err(|_|"LEDGER_APPEND_OPEN_HOLD")?
 };
 file.write_all(line.as_bytes()).and_then(|_|file.sync_all()).map_err(|_|"LEDGER_FSYNC_HOLD")?;
 File::open(registry).and_then(|d|d.sync_all()).map_err(|_|"DIRECTORY_FSYNC_HOLD".to_string())?;
 Ok(format!("SAPPHON337|1|record=ISSUER_SIGNED_DUAL_HIGHWATER_CHALLENGE_CONSUMED_HOLD|rows={}|challenge={}|issuer_key_sha256={pubhash}|dual_checkpoint_sha256={dualhash}|head={}|issuer_independence=UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
 state.rows+1,a[8],hash(body.as_bytes())?))
}
fn run(a:&[String])->Result<String,String>{
 match(a.get(1).map(String::as_str),a.len()){
  (Some("issue"),7) if a[6]=="stdout"=>
   Ok(challenge(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5])?.trim_end().into()),
  (Some("consume"),20)=>consume(a),
  (Some("audit"),3)|(Some("audit"),4)=>{
   let _lock=Lock::take(Path::new(&a[2]))?;let l=ledger(Path::new(&a[2]))?;
   if a.len()==4&&a[3]!=l.head{return Err("EXPECTED_SIGNED_CHALLENGE_HEAD_STALE_HOLD".into());}
   Ok(format!("SAPPHON337|1|audit=VALID_SOURCE_OWNED|rows={}|head={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",l.rows,l.head))
  },
  (Some("capture"),4) if a[3]=="stdout"=>{
   let _lock=Lock::take(Path::new(&a[2]))?;Ok(anchor(&ledger(Path::new(&a[2]))?)?.trim_end().into())
  },
  (Some("readback"),4)=>{
   let _lock=Lock::take(Path::new(&a[2]))?;
   if read(Path::new(&a[3]),2048)?!=anchor(&ledger(Path::new(&a[2]))?)?.as_bytes(){
    return Err("DETACHED_SIGNED_CHALLENGE_HIGHWATER_CHANGED_HOLD".into());
   }
   Ok("SAPPHON337|1|readback=EXACT_SOURCE_OWNED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw".into())
  },
  _=>Err("USAGE issue <issuer_pub> <dual_checkpoint336> <expected_head337> <challenge_nonce64> stdout | consume <registry337> <expected_head337> <issuer_pub> <issuer_pub_sha256> <dual_checkpoint336> <dual_checkpoint_sha256> <nonce64> <message337> <ed25519_sig> <rust336> <issuer_cp327> <rust327> <rust315> <issuer_registry315> <issuer_current_tip315> <rust334> <minority_registry334> <minority_current_tip334> | audit <registry337> [expected_head] | capture <registry337> stdout | readback <registry337> <retained_anchor>".into())
 }
}
fn main(){let args:Vec<_>=env::args().collect();match run(&args){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn hex_gate(){assert!(h64(&"a".repeat(64)));assert!(!h64("x"));}
}
