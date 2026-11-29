//! SAPPHON-289: source-owned pinned public key and append-only nonce highwater.
//! Never modifies the original transaction state. No external enrollment or custody.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{Command,Stdio,exit}};
unsafe extern "C"{fn flock(fd:i32,op:i32)->i32;}
struct Lock(File);
impl Lock{
 fn acquire(dir:&Path)->Result<Self,String>{
  if !dir.is_dir(){return Err("REGISTRY_DIRECTORY_MISSING".into());}
  let f=OpenOptions::new().read(true).write(true).create(true).open(dir.join("nonce.lock")).map_err(|_|"LOCK_OPEN")?;
  if unsafe{flock(f.as_raw_fd(),2)}!=0{return Err("LOCK_FAILED".into());}
  Ok(Self(f))
 }
}
impl Drop for Lock{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn valid_id(s:&str)->bool{!s.is_empty()&&s.len()<=40&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"HASH_SPAWN")?;
 p.stdin.take().ok_or("HASH_STDIN")?.write_all(b).map_err(|_|"HASH_WRITE")?;
 let o=p.wait_with_output().map_err(|_|"HASH_WAIT")?;
 if !o.status.success(){return Err("HASH_FAILED".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"HASH_UTF8")?;
 let h=s.split_whitespace().next().ok_or("HASH_EMPTY")?;
 if !hex64(h){return Err("HASH_FORMAT".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ")?;
 if b.len() as u64>cap{return Err("FILE_RACE_SIZE".into());}Ok(b)
}
fn fingerprint(p:&Path)->Result<String,String>{sha(&read(p,8192)?)}
#[derive(Clone)]
struct Row{witness:String,key:String,nonce:String,head:String}
fn load(dir:&Path)->Result<Vec<Row>,String>{
 let path=dir.join("nonce-ledger.log");
 if !path.exists(){return Ok(vec![]);}
 let bytes=read(&path,65536)?;
 if bytes.last()!=Some(&b'\n'){return Err("LEDGER_TRUNCATED".into());}
 let content=String::from_utf8(bytes).map_err(|_|"LEDGER_UTF8")?;
 let mut rows:Vec<Row>=Vec::new();let mut prev="0".repeat(64);
 for line in content.lines(){
  if rows.len()>=128{return Err("LEDGER_CAPACITY".into());}
  let f:Vec<_>=line.split('|').collect();
  if f.len()!=9||f[0]!="SAPPHON289"||f[1]!="1"||!["ENROLL","ACCEPT"].contains(&f[2])||!valid_id(f[3])||!f[4..].iter().all(|x|hex64(x)){return Err("LEDGER_SCHEMA".into());}
  if f[7]!=prev||sha(f[..8].join("|").as_bytes())?!=f[8]{return Err("LEDGER_CHAIN_OR_HASH".into());}
  if rows.is_empty(){
   if f[2]!="ENROLL"||f[5]!="0".repeat(64)||f[6]!="0".repeat(64){return Err("INITIAL_ENROLLMENT_INVALID".into());}
  }else{
   let p=rows.last().ok_or("LEDGER_UNEXPECTED_EMPTY")?;
   if f[2]!="ACCEPT"||f[3]!=p.witness||f[4]!=p.key||f[5]<=p.nonce.as_str(){return Err("REPLAY_OR_PIN_DIVERGENCE".into());}
  }
  rows.push(Row{witness:f[3].into(),key:f[4].into(),nonce:f[5].into(),head:f[8].into()});
  prev=f[8].into();
 }
 Ok(rows)
}
fn render(kind:&str,witness:&str,key:&str,nonce:&str,bundle:&str,prev:&str)->Result<String,String>{
 let base=format!("SAPPHON289|1|{kind}|{witness}|{key}|{nonce}|{bundle}|{prev}");
 Ok(format!("{base}|{}\n",sha(base.as_bytes())?))
}
fn append(dir:&Path,line:&str,first:bool)->Result<(),String>{
 let path=dir.join("nonce-ledger.log");
 let mut f=if first{OpenOptions::new().write(true).create_new(true).open(&path).map_err(|_|"LEDGER_ALREADY_EXISTS")?}
 else{OpenOptions::new().append(true).open(&path).map_err(|_|"LEDGER_APPEND_OPEN")?};
 f.write_all(line.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|"LEDGER_SYNC")?;
 File::open(dir).and_then(|x|x.sync_all()).map_err(|_|"DIRECTORY_SYNC")?;
 Ok(())
}
fn field<'a>(s:&'a str,key:&str)->Option<&'a str>{
 s.trim().split('|').find_map(|segment|segment.strip_prefix(&format!("{key}=")))
}
fn operate(a:&[String])->Result<String,String>{
 if a.len()<3{return Err("USAGE enroll|audit|accept <registry> ...".into());}
 let dir=Path::new(&a[2]);let _lock=Lock::acquire(dir)?;let rows=load(dir)?;
 match (a[1].as_str(),a.len()){
  ("enroll",5)=>{
   if !rows.is_empty(){return Err("ENROLLMENT_ALREADY_PINNED".into());}
   if !valid_id(&a[3]){return Err("WITNESS_INVALID".into());}
   let fp=fingerprint(Path::new(&a[4]))?;
   let line=render("ENROLL",&a[3],&fp,&"0".repeat(64),&"0".repeat(64),&"0".repeat(64))?;
   append(dir,&line,true)?;
   Ok(format!("SAPPHON289|1|enrollment=SOURCE_OWNED_PIN|key_sha256={fp}|head={}|independent_enrollment=UNVERIFIED|recovery_authorized=false|decision=HOLD|watermark=.dlw",line.trim().split('|').last().unwrap_or("NONE")))
  },
  ("audit",5)|("audit",6)=>{
   let p=rows.last().ok_or("NO_ENROLLMENT")?;
   if p.witness!=a[3]{return Err("WITNESS_NOT_ENROLLED".into());}
   if p.key!=fingerprint(Path::new(&a[4]))?{return Err("KEY_SUBSTITUTION_HOLD".into());}
   if a.len()==6&&a[5]!=p.head{return Err("ROLLBACK_OR_HIGHWATER_MISMATCH_HOLD".into());}
   Ok(format!("SAPPHON289|1|audit=VALID_SOURCE_OWNED|rows={}|highwater={}|head={}|independent_enrollment=UNVERIFIED|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len(),p.nonce,p.head))
  },
  ("accept",10)=>{
   let p=rows.last().ok_or("NO_ENROLLMENT")?;
   let witness=&a[3];let nonce=&a[4];
   if p.witness!=*witness{return Err("WITNESS_NOT_ENROLLED".into());}
   if !hex64(nonce)||nonce<=&p.nonce{return Err("REPLAY_OR_BACKWARD_NONCE_HOLD".into());}
   let key=Path::new(&a[8]);let fp=fingerprint(key)?;
   if fp!=p.key{return Err("KEY_SUBSTITUTION_HOLD".into());}
   // Binary 288 must independently validate the challenged bundle and signature.
   let output=Command::new(&a[9]).arg("verify").arg(&a[6]).arg(&a[7]).arg(key)
    .arg(&a[5]).arg(witness).arg(nonce).output().map_err(|_|"VERIFIER_288_UNAVAILABLE")?;
   if !output.status.success(){return Err("DETACHED_CHALLENGE_INVALID_HOLD".into());}
   let out=String::from_utf8(output.stdout).map_err(|_|"VERIFIER_OUTPUT_UTF8")?;
   if !out.starts_with("SAPPHON288|1|signature=VALID_ED25519|")||!out.contains("|independent_custody=UNVERIFIED|")||!out.contains("|recovery_authorized=false|"){return Err("VERIFIER_OUTPUT_UNEXPECTED".into());}
   let bundle=field(&out,"bundle_sha256").ok_or("VERIFIER_BUNDLE_MISSING")?;
   if !hex64(bundle)||fp!=fingerprint(key)?{return Err("BUNDLE_OR_KEY_CHANGED_HOLD".into());}
   let line=render("ACCEPT",witness,&fp,nonce,bundle,&p.head)?;
   append(dir,&line,false)?;
   Ok(format!("SAPPHON289|1|accept=SOURCE_OWNED|highwater={nonce}|head={}|independent_enrollment=UNVERIFIED|recovery_authorized=false|decision=HOLD|watermark=.dlw",line.trim().split('|').last().unwrap_or("NONE")))
  },
  _=>Err("USAGE enroll <registry> <witness> <pubkey> | audit <registry> <witness> <pubkey> [expected_head] | accept <registry> <witness> <nonce64> <bundle> <challenge> <signature> <pubkey> <rust288>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(x)=>println!("{x}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn rendered_row_has_nine_fields(){assert_eq!(render("ENROLL","w",&"a".repeat(64),&"0".repeat(64),&"0".repeat(64),&"0".repeat(64)).unwrap().trim().split('|').count(),9);}
 #[test]fn strict_nonce(){assert!(hex64(&"a".repeat(64)));assert!(!hex64("a"));}
 #[test]fn reject_bad_witness(){assert!(!valid_id("../path"));assert!(valid_id("witness_1"));}
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
}
