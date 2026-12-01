//! SAPPHON-329: real Ed25519 issuer signature on an exact SAPPHON-328 frozen
//! dual-reference checkpoint, and replay-rejecting challenge ledger. Source-owned HOLD.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{Command,Stdio,exit}};
unsafe extern "C"{fn flock(fd:i32,op:i32)->i32;}
struct Guard(File);
impl Guard{fn new(dir:&Path)->Result<Self,String>{
 if !dir.is_dir(){return Err("REGISTRY_MISSING_HOLD".into());}
 let p=dir.join("signed-dual-challenges.lock");
 if p.symlink_metadata().is_ok_and(|m|m.file_type().is_symlink()){return Err("LOCK_SYMLINK_HOLD".into());}
 let f=OpenOptions::new().read(true).write(true).create(true).open(p).map_err(|_|"LOCK_OPEN_HOLD")?;
 if unsafe{flock(f.as_raw_fd(),2)}!=0{return Err("LOCK_FAILED_HOLD".into());}Ok(Self(f))
}}
impl Drop for Guard{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut c=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 c.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_INPUT_HOLD")?;
 let o=c.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_RACE_HOLD".into());}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{let prefix=format!("{k}=");s.trim().split('|').find_map(|v|v.strip_prefix(&prefix))}
struct Ledger{count:usize,head:String,seen:Vec<String>,first_cp:Option<String>}
fn ledger(dir:&Path)->Result<Ledger,String>{
 let path=dir.join("signed-dual-challenges.log");
 if !path.exists(){return Ok(Ledger{count:0,head:"0".repeat(64),seen:vec![],first_cp:None});}
 let bytes=read(&path,1048576)?;
 if bytes.is_empty()||!bytes.ends_with(b"\n"){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let t=String::from_utf8(bytes).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let mut ret=Ledger{count:0,head:"0".repeat(64),seen:vec![],first_cp:None};
 for line in t.lines(){
  if ret.count>=1024{return Err("CAPACITY_HOLD".into());}
  let f:Vec<_>=line.split('|').collect();
  if f.len()!=8||f[0]!="SAPPHON329"||f[1]!="1"||f[2]!=(ret.count+1).to_string()||
     !f[3..].iter().all(|v|hex(v))||f[6]!=ret.head||
     sha(f[..7].join("|").as_bytes())?!=f[7]||
     ret.seen.iter().any(|x|x==f[3]){return Err("LEDGER_CHAIN_OR_NONCE_REPLAY_HOLD".into());}
  if ret.first_cp.is_none(){ret.first_cp=Some(f[4].into());}
  ret.count+=1;ret.head=f[7].into();ret.seen.push(f[3].into());
 }
 Ok(ret)
}
fn row(n:usize,nonce:&str,cp:&str,key:&str,prior:&str)->Result<String,String>{
 if ![nonce,cp,key,prior].iter().all(|v|hex(v)){return Err("ROW_FIELD_HOLD".into());}
 let body=format!("SAPPHON329|1|{n}|{nonce}|{cp}|{key}|{prior}");
 Ok(format!("{body}|{}\n",sha(body.as_bytes())?))
}
fn anchor(state:&Ledger)->Result<String,String>{
 let first=state.first_cp.clone().unwrap_or_else(||"0".repeat(64));
 let body=format!("SAPPHON329ANCHOR|1|rows={}|head={}|first_checkpoint_sha256={first}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",state.count,state.head);
 Ok(format!("{body}ANCHOR_SHA256|{}\n",sha(body.as_bytes())?))
}
fn message(pubkey:&Path,cp:&Path,expected:&str,nonce:&str)->Result<String,String>{
 if !hex(expected)||!hex(nonce){return Err("EXPECTED_OR_CHALLENGE_FORMAT_HOLD".into());}
 let key=sha(&read(pubkey,8192)?)?;let cp=sha(&read(cp,2048)?)?;
 let body=format!("SAPPHON329CHALLENGE|1|nonce={nonce}|expected_head={expected}|issuer_key_sha256={key}|dual_checkpoint_sha256={cp}|issuer_independence=UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 Ok(format!("{body}CHALLENGE_SHA256|{}\n",sha(body.as_bytes())?))
}
fn native(a:&[String])->Result<(),String>{
 // consume reg expected b328 cp328 b327 cp327 b315 issuerreg issuertip b324 minorreg minortip nonce pub pinpub pincp msg sig
 let cp_text=String::from_utf8(read(Path::new(&a[5]),2048)?).map_err(|_|"DUAL_CHECKPOINT_UTF8_HOLD")?;
 let session=field(cp_text.lines().next().ok_or("DUAL_CHECKPOINT_EMPTY_HOLD")?,"session_challenge").ok_or("DUAL_SESSION_MISSING_HOLD")?;
 if !hex(session){return Err("DUAL_SESSION_FORMAT_HOLD".into());}
 let o=Command::new(&a[4]).arg("verify").args(&a[5..14]).arg(session).output().map_err(|_|"NATIVE328_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE328_DUAL_ANCESTRY_REJECTED_HOLD".into());}
 let verified=String::from_utf8(o.stdout).map_err(|_|"NATIVE328_UTF8_HOLD")?;
 if verified.lines().count()!=1||!verified.starts_with("SAPPHON328|1|verification=DUAL_REFERENCE_RECONCILED_HOLD|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|verified.contains(x)){
  return Err("NATIVE328_SECURITY_FIELDS_HOLD".into());
 }
 let auth=Command::new(&a[8]).arg("authorize").arg(&a[9]).arg(&a[15]).arg(&a[10]).output().map_err(|_|"NATIVE315_UNAVAILABLE_HOLD")?;
 if !auth.status.success(){return Err("ISSUER_RETIRED_OR_ANCHOR_STALE_HOLD".into());}
 let t=String::from_utf8(auth.stdout).map_err(|_|"NATIVE315_UTF8_HOLD")?;
 if !t.starts_with("SAPPHON315|1|key_status=CURRENT_SOURCE_OWNED_ONLY|")||!t.contains("|recovery_authorized=false|"){
  return Err("ISSUER_AUTHENTICATION_SCHEMA_HOLD".into());
 }
 Ok(())
}
fn consume(a:&[String])->Result<String,String>{
 let registry=Path::new(&a[2]);let _guard=Guard::new(registry)?;let prior=ledger(registry)?;
 if !hex(&a[3])||prior.head!=a[3]{return Err("EXPECTED_CHALLENGE_HIGHWATER_STALE_HOLD".into());}
 if !hex(&a[14]){return Err("NONCE_FORMAT_HOLD".into());}
 if prior.seen.iter().any(|v|v==&a[14]){return Err("SIGNED_CHALLENGE_REPLAY_HOLD".into());}
 if prior.count>=1024{return Err("CHALLENGE_CAPACITY_HOLD".into());}
 let key=sha(&read(Path::new(&a[15]),8192)?)?;
 let cp=sha(&read(Path::new(&a[5]),2048)?)?;
 if !hex(&a[16])||key!=a[16]{return Err("ISSUER_KEY_PIN_REPLACED_HOLD".into());}
 if !hex(&a[17])||cp!=a[17]{return Err("DUAL_CHECKPOINT_PIN_REPLACED_HOLD".into());}
 if read(Path::new(&a[18]),2048)?!=message(Path::new(&a[15]),Path::new(&a[5]),&a[3],&a[14])?.as_bytes(){
  return Err("SIGNED_CHALLENGE_ANCESTRY_REPLACED_HOLD".into());
 }
 if read(Path::new(&a[19]),64)?.len()!=64{return Err("SIGNATURE_SIZE_HOLD".into());}
 let signature=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"])
  .arg(&a[15]).arg("-in").arg(&a[18]).arg("-sigfile").arg(&a[19]).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !signature.status.success(){return Err("ISSUER_ED25519_SIGNATURE_INVALID_HOLD".into());}
 native(a)?;
 if cp!=sha(&read(Path::new(&a[5]),2048)?)?||key!=sha(&read(Path::new(&a[15]),8192)?)?{
  return Err("NON_ATOMIC_REFERENCE_CHANGED_HOLD".into());
 }
 let line=row(prior.count+1,&a[14],&cp,&key,&prior.head)?;
 let file=registry.join("signed-dual-challenges.log");
 let mut out=if prior.count==0{OpenOptions::new().write(true).create_new(true).open(file).map_err(|_|"CREATE_COLLISION_HOLD")?}
 else{OpenOptions::new().append(true).open(file).map_err(|_|"APPEND_OPEN_HOLD")?};
 out.write_all(line.as_bytes()).and_then(|_|out.sync_all()).map_err(|_|"CHALLENGE_SYNC_HOLD")?;
 File::open(registry).and_then(|d|d.sync_all()).map_err(|_|"DIRECTORY_SYNC_HOLD".to_owned())?;
 Ok(format!("SAPPHON329|1|record=SIGNED_DUAL_CHALLENGE_CONSUMED_HOLD|rows={}|nonce={}|issuer_key_sha256={key}|dual_checkpoint_sha256={cp}|head={}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",
 prior.count+1,a[14],line.trim().rsplit('|').next().unwrap_or("NONE")))
}
fn run(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("issue"),7) if a[6]=="stdout"=>
   Ok(message(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5])?.trim_end().into()),
  (Some("consume"),20)=>consume(a),
  (Some("audit"),3)|(Some("audit"),4)=>{
   let _guard=Guard::new(Path::new(&a[2]))?;let l=ledger(Path::new(&a[2]))?;
   if a.len()==4&&a[3]!=l.head{return Err("EXPECTED_CHALLENGE_HIGHWATER_STALE_HOLD".into());}
   Ok(format!("SAPPHON329|1|audit=VALID_SOURCE_OWNED|rows={}|head={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",l.count,l.head))
  },
  (Some("capture"),4) if a[3]=="stdout"=>{
   let _guard=Guard::new(Path::new(&a[2]))?;
   Ok(anchor(&ledger(Path::new(&a[2]))?)?.trim_end().into())
  },
  (Some("readback"),4)=>{
   let _guard=Guard::new(Path::new(&a[2]))?;
   if read(Path::new(&a[3]),2048)?!=anchor(&ledger(Path::new(&a[2]))?)?.as_bytes(){
    return Err("DETACHED_CHALLENGE_HIGHWATER_MISMATCH_HOLD".into());
   }
   Ok("SAPPHON329|1|readback=EXACT_SOURCE_OWNED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw".into())
  },
  _=>Err("USAGE issue <issuer_pub> <dual_checkpoint328> <prior329_head64> <nonce64> stdout | consume <reg329> <prior329_head64> <b328> <dual_checkpoint328> <b327> <cp327> <b315> <issuer_registry> <issuer_anchor> <b324> <minor_registry> <minor_anchor> <nonce64> <issuer_pub> <issuer_pub_pin64> <dual_cp_pin64> <challenge_message> <ed25519_signature> | audit <reg329> [head64] | capture <reg329> stdout | readback <reg329> <anchor>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn row_format(){assert_eq!(row(1,&"1".repeat(64),&"2".repeat(64),&"3".repeat(64),&"0".repeat(64)).unwrap().trim().split('|').count(),8);}
}
