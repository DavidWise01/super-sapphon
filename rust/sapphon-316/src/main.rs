//! SAPPHON-316: generation-pinned, signed challenge replay ledger over native 315.
//! Local signatures and source-owned anchors never count as independent witness custody.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{Command,Stdio,exit}};
unsafe extern "C" {fn flock(fd:i32,operation:i32)->i32;}
struct Lock(File);
impl Lock {fn new(dir:&Path)->Result<Self,String>{
 if !dir.is_dir(){return Err("REGISTRY_DIRECTORY_MISSING_HOLD".into());}
 let p=dir.join("generation.lock");
 if p.symlink_metadata().is_ok_and(|m|m.file_type().is_symlink()){return Err("LOCK_SYMLINK_HOLD".into());}
 let f=OpenOptions::new().read(true).write(true).create(true).open(&p).map_err(|_|"LOCK_OPEN_HOLD")?;
 if unsafe{flock(f.as_raw_fd(),2)}!=0{return Err("LOCK_FAILED_HOLD".into());}Ok(Self(f))
}}
impl Drop for Lock {fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(data:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(data).map_err(|_|"SHA_INPUT_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let t=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=t.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_RACE_OR_SIZE_HOLD".into());}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{let tag=format!("{k}=");s.trim().split('|').find_map(|p|p.strip_prefix(&tag))}
#[derive(Clone)]
struct Generation{index:usize,head:String,key:String,anchor:String}
fn native315(bin:&Path,reg:&Path,key:&Path,anchor:&Path)->Result<Generation,String>{
 let before=read(anchor,2048)?;
 let key_hash=sha(&read(key,8192)?)?;
 let out=Command::new(bin).arg("authorize").arg(reg).arg(key).arg(anchor).output().map_err(|_|"NATIVE315_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE315_RETIRED_OR_STALE_KEY_HOLD".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"NATIVE315_UTF8_HOLD")?;
 if s.lines().count()!=1||!s.starts_with("SAPPHON315|1|key_status=CURRENT_SOURCE_OWNED_ONLY|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|s.contains(x)){return Err("NATIVE315_UNTRUSTED_HOLD".into());}
 let audit=Command::new(bin).arg("audit").arg(reg).output().map_err(|_|"NATIVE315_AUDIT_UNAVAILABLE_HOLD")?;
 if !audit.status.success(){return Err("NATIVE315_AUDIT_REJECTED_HOLD".into());}
 let t=String::from_utf8(audit.stdout).map_err(|_|"NATIVE315_AUDIT_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.starts_with("SAPPHON315|1|audit=VALID_SOURCE_OWNED|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|x|t.contains(x)){return Err("NATIVE315_AUDIT_UNTRUSTED_HOLD".into());}
 let num=field(&t,"rows").ok_or("GENERATION_MISSING_HOLD")?;
 let n=num.parse::<usize>().map_err(|_|"GENERATION_FORMAT_HOLD")?;
 if n==0||n>1024||n.to_string()!=num{return Err("GENERATION_BOUNDS_HOLD".into());}
 let head=field(&t,"head").ok_or("HEAD_MISSING_HOLD")?;
 if !h64(head)||field(&t,"current_key")!=Some(key_hash.as_str())||field(&s,"head")!=Some(head){
  return Err("NATIVE315_GENERATION_MISMATCH_HOLD".into());
 }
 if read(anchor,2048)?!=before{return Err("ANCHOR_CHANGED_DURING_CHECK_HOLD".into());}
 Ok(Generation{index:n,head:head.into(),key:key_hash,anchor:sha(&before)?})
}
fn message(g:&Generation,nonce:&str)->Result<String,String>{
 if !h64(nonce){return Err("CHALLENGE_FORMAT_HOLD".into());}
 let body=format!("SAPPHON316CHALLENGE|1|generation={}|rotation_head={}|current_key_sha256={}|retained_anchor_sha256={}|nonce={nonce}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",g.index,g.head,g.key,g.anchor);
 Ok(format!("{body}CHALLENGE_SHA256|{}\n",sha(body.as_bytes())?))
}
#[derive(Clone)]struct Entry{nonce:String,head:String}
fn row(seq:usize,nonce:&str,gen:usize,rotation:&str,key:&str,message:&str,signature:&str,prev:&str)->Result<String,String>{
 if gen==0||gen>1024||![nonce,rotation,key,message,signature,prev].iter().all(|x|h64(x)){return Err("ROW_FORMAT_HOLD".into());}
 let b=format!("SAPPHON316|1|{seq}|{nonce}|{gen}|{rotation}|{key}|{message}|{signature}|{prev}");
 Ok(format!("{b}|{}\n",sha(b.as_bytes())?))
}
fn history(dir:&Path)->Result<Vec<Entry>,String>{
 let p=dir.join("signed-generations.log");
 if !p.exists(){return Ok(vec![]);}
 let b=read(&p,1048576)?;
 if b.is_empty()||!b.ends_with(b"\n"){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let s=String::from_utf8(b).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let mut out:Vec<Entry>=vec![];let mut prev="0".repeat(64);
 for ln in s.lines(){
  if out.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
  let f:Vec<_>=ln.split('|').collect();
  if f.len()!=11||f[0]!="SAPPHON316"||f[1]!="1"||f[2]!=(out.len()+1).to_string()||
     !h64(f[3])||f[4].parse::<usize>().ok().is_none_or(|n|n==0||n>1024||n.to_string()!=f[4])||
     !f[5..].iter().all(|v|h64(v))||f[9]!=prev||
     sha(f[..10].join("|").as_bytes())?!=f[10]||out.iter().any(|x|x.nonce==f[3]){
   return Err("LEDGER_CHAIN_OR_REPLAY_HOLD".into());
  }
  prev=f[10].into();out.push(Entry{nonce:f[3].into(),head:prev.clone()});
 }
 Ok(out)
}
fn anchor(rows:&[Entry])->Result<String,String>{
 let h=rows.last().map(|x|x.head.clone()).unwrap_or_else(||"0".repeat(64));
 let b=format!("SAPPHON316ANCHOR|1|rows={}|head={h}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",rows.len());
 Ok(format!("{b}ANCHOR_SHA256|{}\n",sha(b.as_bytes())?))
}
fn append(dir:&Path,rows:&[Entry],line:&str)->Result<(),String>{
 let p=dir.join("signed-generations.log");
 let mut file=if rows.is_empty(){OpenOptions::new().create_new(true).write(true).open(&p).map_err(|_|"CREATE_COLLISION_HOLD")?}
 else{OpenOptions::new().append(true).open(&p).map_err(|_|"APPEND_OPEN_HOLD")?};
 file.write_all(line.as_bytes()).and_then(|_|file.sync_all()).map_err(|_|"LEDGER_SYNC_HOLD")?;
 File::open(dir).and_then(|f|f.sync_all()).map_err(|_|"DIRECTORY_SYNC_HOLD".to_owned())
}
fn operation(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("prepare"),8)=>{
   if a[7]!="stdout"{return Err("STDOUT_ONLY_HOLD".into());}
   let g=native315(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]))?;
   Ok(message(&g,&a[6])?.trim_end().into())
  },
  (Some("consume"),10)=>{
   // consume receipt_registry rust315 rotation_registry pub anchor challenge_file signature nonce
   let dir=Path::new(&a[2]);let _guard=Lock::new(dir)?;let rows=history(dir)?;
   if !h64(&a[9]){return Err("NONCE_FORMAT_HOLD".into());}
   if rows.iter().any(|x|x.nonce==a[9]){return Err("CHALLENGE_REPLAY_ACROSS_GENERATIONS_HOLD".into());}
   if rows.len()>=1024{return Err("CAPACITY_HOLD".into());}
   let g=native315(Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]))?;
   let expected=message(&g,&a[9])?;
   if read(Path::new(&a[7]),2048)?!=expected.as_bytes(){return Err("CHALLENGE_GENERATION_OR_NONCE_MISMATCH_HOLD".into());}
   let sig=read(Path::new(&a[8]),64)?;
   if sig.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into());}
   let result=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"]).arg(&a[5]).arg("-in").arg(&a[7]).arg("-sigfile").arg(&a[8]).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
   if !result.status.success(){return Err("GENERATION_SIGNATURE_INVALID_HOLD".into());}
   // Re-read exact rotation anchor after signature check to narrow ordinary races.
   if native315(Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]),Path::new(&a[6]))?.head!=g.head{
    return Err("ROTATION_CHANGED_BEFORE_APPEND_HOLD".into());
   }
   let prev=rows.last().map(|x|x.head.clone()).unwrap_or_else(||"0".repeat(64));
   let line=row(rows.len()+1,&a[9],g.index,&g.head,&g.key,&sha(expected.as_bytes())?,&sha(&sig)?,&prev)?;
   append(dir,&rows,&line)?;
   Ok(format!("SAPPHON316|1|record=GENERATION_PINNED_SIGNED_NONCE_RETAINED|rows={}|generation={}|rotation_head={}|current_key={}|nonce={}|head={}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len()+1,g.index,g.head,g.key,a[9],line.trim().rsplit('|').next().unwrap_or("NONE")))
  },
  (Some("audit"),3)|(Some("audit"),4)=>{
   let dir=Path::new(&a[2]);let _guard=Lock::new(dir)?;let rows=history(dir)?;
   let tip=rows.last().map(|x|x.head.clone()).unwrap_or_else(||"0".repeat(64));
   if a.len()==4&&a[3]!=tip{return Err("EXPECTED_HIGHWATER_STALE_HOLD".into());}
   Ok(format!("SAPPHON316|1|audit=VALID_SOURCE_OWNED|rows={}|head={tip}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len()))
  },
  (Some("capture"),4) if a[3]=="stdout"=>{
   let _guard=Lock::new(Path::new(&a[2]))?;
   Ok(anchor(&history(Path::new(&a[2]))?)?.trim_end().into())
  },
  (Some("readback"),4)=>{
   let _guard=Lock::new(Path::new(&a[2]))?;
   let rows=history(Path::new(&a[2]))?;
   if read(Path::new(&a[3]),2048)?!=anchor(&rows)?.as_bytes(){return Err("DETACHED_HIGHWATER_MISMATCH_HOLD".into());}
   Ok(format!("SAPPHON316|1|readback=EXACT_SOURCE_OWNED|rows={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len()))
  },
  _=>Err("USAGE prepare <rust315> <rotation_registry> <current_pub> <rotation_anchor> <nonce64> stdout | consume <receipt_registry> <rust315> <rotation_registry> <current_pub> <rotation_anchor> <challenge_file> <signature_file> <nonce64> | audit <receipt_registry> [head] | capture <receipt_registry> stdout | readback <receipt_registry> <anchor>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operation(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests {
 use super::*;
 #[test]fn hash_known(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn nonce_format(){assert!(h64(&"f".repeat(64)));assert!(!h64("short"));}
 #[test]fn row_schema(){assert_eq!(row(1,&"a".repeat(64),1,&"b".repeat(64),&"c".repeat(64),&"d".repeat(64),&"e".repeat(64),&"0".repeat(64)).unwrap().trim().split('|').count(),11);}
}
