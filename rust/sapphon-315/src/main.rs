//! SAPPHON-315: append-only key-rotation chronology; source-owned custody HOLD.
//! Current-key admission requires exact retained head and current key; historical keys
//! remain observable but cannot authorize a new action. No independent custody implied.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{Command,Stdio,exit}};
unsafe extern "C"{fn flock(fd:i32,op:i32)->i32;}
struct Guard(File);
impl Guard{
 fn new(dir:&Path)->Result<Self,String>{
  if !dir.is_dir(){return Err("REGISTRY_DIRECTORY_MISSING_HOLD".into());}
  let p=dir.join("rotation.lock");
  if p.symlink_metadata().is_ok_and(|m|m.file_type().is_symlink()){return Err("LOCK_SYMLINK_HOLD".into());}
  let f=OpenOptions::new().read(true).write(true).create(true).open(&p).map_err(|_|"LOCK_OPEN_HOLD")?;
  if unsafe{flock(f.as_raw_fd(),2)}!=0{return Err("LOCK_FAILED_HOLD".into());}Ok(Self(f))
 }
}
impl Drop for Guard{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn hex(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn name(v:&str)->bool{!v.is_empty()&&v.len()<=48&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut child=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 child.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(bytes).map_err(|_|"SHA_INPUT_HOLD")?;
 let out=child.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !out.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=vec![];File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_RACE_HOLD".into());}Ok(b)
}
#[derive(Clone)]struct Record{seq:usize,kind:String,who:String,old:String,new:String,nonce:String,head:String}
fn line(seq:usize,kind:&str,who:&str,old:&str,new:&str,nonce:&str,prior:&str)->Result<String,String>{
 if !["ENROLL","ROTATE"].contains(&kind)||!name(who)||![old,new,nonce,prior].iter().all(|v|hex(v)){return Err("ROW_FIELDS_HOLD".into());}
 let body=format!("SAPPHON315|1|{seq}|{kind}|{who}|{old}|{new}|{nonce}|{prior}");
 Ok(format!("{body}|{}\n",sha(body.as_bytes())?))
}
fn records(dir:&Path)->Result<Vec<Record>,String>{
 let p=dir.join("enrollment-rotations.log");
 if !p.exists(){return Ok(vec![]);}
 let b=read(&p,1048576)?;
 if b.is_empty()||!b.ends_with(b"\n"){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let text=String::from_utf8(b).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let mut ret:Vec<Record>=vec![];let mut previous="0".repeat(64);
 for s in text.lines(){
  if ret.len()>=1024{return Err("CAPACITY_HOLD".into());}
  let f:Vec<_>=s.split('|').collect();
  if f.len()!=10||f[0]!="SAPPHON315"||f[1]!="1"||f[2]!=(ret.len()+1).to_string()||
   !name(f[4])||!f[5..].iter().all(|v|hex(v))||f[8]!=previous||
   !["ENROLL","ROTATE"].contains(&f[3])||sha(f[..9].join("|").as_bytes())?!=f[9]{
   return Err("LEDGER_SCHEMA_CHAIN_HOLD".into());
  }
  if ret.is_empty(){
   if f[3]!="ENROLL"||f[5]!="0".repeat(64)||f[7]!="0".repeat(64){return Err("GENESIS_INVALID_HOLD".into());}
  }else{
   let last=ret.last().ok_or("MISSING_LAST_HOLD")?;
   if f[3]!="ROTATE"||f[4]!=last.who||f[5]!=last.new||
      f[6]==last.new||ret.iter().any(|r|r.new==f[6])||
      ret.iter().any(|r|r.nonce==f[7]){return Err("ROTATION_ANCESTRY_OR_KEY_REUSE_HOLD".into());}
  }
  previous=f[9].into();
  ret.push(Record{seq:ret.len()+1,kind:f[3].into(),who:f[4].into(),old:f[5].into(),new:f[6].into(),nonce:f[7].into(),head:previous.clone()});
 }
 Ok(ret)
}
fn current(rows:&[Record])->Result<&Record,String>{rows.last().ok_or("REGISTRY_UNENROLLED_HOLD".into())}
fn highwater(rows:&[Record])->Result<String,String>{
 let head=rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
 let body=format!("SAPPHON315ANCHOR|1|rows={}|head={head}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",rows.len());
 Ok(format!("{body}ANCHOR_SHA256|{}\n",sha(body.as_bytes())?))
}
fn append(dir:&Path,rows:&[Record],s:&str)->Result<(),String>{
 let p=dir.join("enrollment-rotations.log");
 let mut f=if rows.is_empty(){OpenOptions::new().create_new(true).write(true).open(&p).map_err(|_|"CREATE_COLLISION_HOLD")?}
 else{OpenOptions::new().append(true).open(&p).map_err(|_|"APPEND_OPEN_HOLD")?};
 f.write_all(s.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|"LOG_SYNC_HOLD")?;
 File::open(dir).and_then(|d|d.sync_all()).map_err(|_|"DIR_SYNC_HOLD")?;
 Ok(())
}
fn transition(rows:&[Record],who:&str,old:&str,new:&str,nonce:&str)->Result<String,String>{
 let prior=current(rows)?;
 if prior.who!=who||prior.new!=old{return Err("STALE_OR_WRONG_CURRENT_KEY_HOLD".into());}
 if old==new||rows.iter().any(|r|r.new==new){return Err("KEY_REUSE_HOLD".into());}
 if !hex(nonce)||nonce=="0".repeat(64)||rows.iter().any(|r|r.nonce==nonce){return Err("ROTATION_NONCE_REPLAY_HOLD".into());}
 let body=format!("SAPPHON315TRANSITION|1|seq={}|controller={who}|previous_key={old}|successor_key={new}|nonce={nonce}|previous_head={}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",rows.len()+1,prior.head);
 Ok(format!("{body}TRANSITION_SHA256|{}\n",sha(body.as_bytes())?))
}
fn verify_sig(pubkey:&Path,sig:&Path,message:&Path)->Result<(),String>{
 let bytes=read(sig,64)?;
 if bytes.len()!=64{return Err("SIGNATURE_SIZE_HOLD".into());}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"]).arg(pubkey).arg("-in").arg(message).arg("-sigfile").arg(sig).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("SIGNATURE_INVALID_HOLD".into());}Ok(())
}
fn op(a:&[String])->Result<String,String>{
 if a.len()<3{return Err("USAGE enroll|prepare|rotate|authorize|audit|capture|readback".into());}
 let dir=Path::new(&a[2]);let _lock=Guard::new(dir)?;
 let rows=records(dir)?;
 match (a[1].as_str(),a.len()){
  ("enroll",5)=>{
   if !rows.is_empty(){return Err("ENROLLMENT_ALREADY_PRESENT_HOLD".into());}
   if !name(&a[3]){return Err("CONTROLLER_ID_HOLD".into());}
   let new=sha(&read(Path::new(&a[4]),8192)?)?;
   let s=line(1,"ENROLL",&a[3],&"0".repeat(64),&new,&"0".repeat(64),&"0".repeat(64))?;
   append(dir,&rows,&s)?;
   Ok(format!("SAPPHON315|1|record=SOURCE_OWNED_ENROLLMENT_HOLD|controller={}|key={new}|head={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",a[3],s.trim().rsplit('|').next().unwrap_or("NONE")))
  },
  ("prepare",7)=>{
   if a[6]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   let old=sha(&read(Path::new(&a[3]),8192)?)?;
   let new=sha(&read(Path::new(&a[4]),8192)?)?;
   Ok(transition(&rows,&current(&rows)?.who,&old,&new,&a[5])?.trim_end().into())
  },
  ("rotate",10)=>{
   let old=sha(&read(Path::new(&a[3]),8192)?)?;
   let new=sha(&read(Path::new(&a[4]),8192)?)?;
   if a[9]!=current(&rows)?.head{return Err("EXPECTED_HIGHWATER_STALE_HOLD".into());}
   let t=transition(&rows,&current(&rows)?.who,&old,&new,&a[8])?;
   if read(Path::new(&a[5]),2048)?!=t.as_bytes(){return Err("TRANSITION_BYTES_CHANGED_HOLD".into());}
   verify_sig(Path::new(&a[3]),Path::new(&a[6]),Path::new(&a[5]))?;
   verify_sig(Path::new(&a[4]),Path::new(&a[7]),Path::new(&a[5]))?;
   let s=line(rows.len()+1,"ROTATE",&current(&rows)?.who,&old,&new,&a[8],&a[9])?;
   append(dir,&rows,&s)?;
   Ok(format!("SAPPHON315|1|record=DUAL_SIGNED_ROTATION_HOLD|rows={}|retired_key={old}|current_key={new}|head={}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len()+1,s.trim().rsplit('|').next().unwrap_or("NONE")))
  },
  ("authorize",5)=>{
   let key=sha(&read(Path::new(&a[3]),8192)?)?;
   if read(Path::new(&a[4]),2048)?!=highwater(&rows)?.as_bytes(){return Err("PINNED_HIGHWATER_CHANGED_HOLD".into());}
   if key!=current(&rows)?.new{
    if rows.iter().any(|r|r.new==key){return Err("RETIRED_KEY_QUARANTINED_HOLD".into());}
    return Err("UNENROLLED_KEY_DENIED_HOLD".into());
   }
   Ok(format!("SAPPHON315|1|key_status=CURRENT_SOURCE_OWNED_ONLY|head={}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",current(&rows)?.head))
  },
  ("audit",3)|("audit",4)=>{
   let head=rows.last().map(|r|r.head.clone()).unwrap_or_else(||"0".repeat(64));
   if a.len()==4&&a[3]!=head{return Err("EXPECTED_HIGHWATER_STALE_HOLD".into());}
   Ok(format!("SAPPHON315|1|audit=VALID_SOURCE_OWNED|rows={}|head={head}|current_key={}|retired_keys={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len(),rows.last().map(|r|r.new.as_str()).unwrap_or("NONE"),rows.len().saturating_sub(1)))
  },
  ("capture",4) if a[3]=="stdout"=>Ok(highwater(&rows)?.trim_end().into()),
  ("readback",4)=>{
   if read(Path::new(&a[3]),2048)?!=highwater(&rows)?.as_bytes(){return Err("DETACHED_HIGHWATER_CHANGED_HOLD".into());}
   Ok(format!("SAPPHON315|1|readback=EXACT_SOURCE_OWNED|rows={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len()))
  },
  _=>Err("USAGE enroll <registry> <controller> <pub> | prepare <registry> <old_pub> <new_pub> <nonce64> stdout | rotate <registry> <old_pub> <new_pub> <transition_file> <old_sig> <new_sig> <nonce64> <expected_head> | authorize <registry> <pub> <retained_anchor> | audit <registry> [expected_head] | capture <registry> stdout | readback <registry> <anchor>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match op(&a){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn controller_gate(){assert!(name("custodian_a"));assert!(!name("../bad"));}
 #[test]fn row_fields(){assert_eq!(line(1,"ENROLL","a",&"0".repeat(64),&"1".repeat(64),&"0".repeat(64),&"0".repeat(64)).unwrap().trim().split('|').count(),10);}
}
