//! SAPPHON-319: append-only, challenge-unique paired signed-receipt historical ledger.
//! Native 318 validates Ed25519 signatures and native 317 dual-ledger ancestry before append.
//! Local custody and pins are source-owned; two key claims never constitute independent quorum.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{Command,Stdio,exit}};
unsafe extern "C" {fn flock(fd:i32,op:i32)->i32;}
struct Guard(File);
impl Guard {
 fn acquire(dir:&Path)->Result<Self,String>{
  if !dir.is_dir(){return Err("REGISTRY_DIRECTORY_MISSING_HOLD".into());}
  let lock=dir.join("receipt-history.lock");
  if lock.symlink_metadata().is_ok_and(|m|m.file_type().is_symlink()){return Err("LOCK_SYMLINK_HOLD".into());}
  let f=OpenOptions::new().read(true).write(true).create(true).open(lock).map_err(|_|"LOCK_OPEN_HOLD")?;
  if unsafe{flock(f.as_raw_fd(),2)}!=0{return Err("LOCK_ACQUIRE_HOLD".into());}Ok(Self(f))
 }
}
impl Drop for Guard{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(b).map_err(|_|"SHA_INPUT_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into());}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut v=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut v).map_err(|_|"FILE_READ_HOLD")?;
 if v.len() as u64>cap{return Err("FILE_RACE_HOLD".into());}Ok(v)
}
fn field<'a>(line:&'a str,k:&str)->Option<&'a str>{let prefix=format!("{k}=");line.trim().split('|').find_map(|x|x.strip_prefix(&prefix))}
#[derive(Clone)]struct Entry{challenge:String,head:String}
fn row(seq:usize,nonce:&str,freeze:&str,key_a:&str,key_b:&str,receipt_a:&str,receipt_b:&str,sig_a:&str,sig_b:&str,prev:&str)->Result<String,String>{
 if ![nonce,freeze,key_a,key_b,receipt_a,receipt_b,sig_a,sig_b,prev].iter().all(|x|h64(x)){
  return Err("ROW_FIELDS_INVALID_HOLD".into());
 }
 let body=format!("SAPPHON319|1|{seq}|{nonce}|{freeze}|{key_a}|{key_b}|{receipt_a}|{receipt_b}|{sig_a}|{sig_b}|{prev}");
 Ok(format!("{body}|{}\n",sha(body.as_bytes())?))
}
fn history(dir:&Path)->Result<Vec<Entry>,String>{
 let p=dir.join("custody-receipt-pairs.log");
 if !p.exists(){return Ok(vec![]);}
 let b=read(&p,1048576)?;
 if b.is_empty()||!b.ends_with(b"\n"){return Err("LEDGER_TRUNCATED_HOLD".into());}
 let text=String::from_utf8(b).map_err(|_|"LEDGER_UTF8_HOLD")?;
 let mut out:Vec<Entry>=vec![];let mut previous="0".repeat(64);
 for ln in text.lines(){
  if out.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
  let f:Vec<&str>=ln.split('|').collect();
  if f.len()!=13||f[0]!="SAPPHON319"||f[1]!="1"||f[2]!=(out.len()+1).to_string()||
   !f[3..].iter().all(|x|h64(x))||f[11]!=previous||
   sha(f[..12].join("|").as_bytes())?!=f[12]||
   out.iter().any(|e|e.challenge==f[3]){
    return Err("LEDGER_CHAIN_OR_REPLAY_HOLD".into());
   }
  previous=f[12].into();out.push(Entry{challenge:f[3].into(),head:previous.clone()});
 }
 Ok(out)
}
fn anchor(rows:&[Entry])->Result<String,String>{
 let tip=rows.last().map(|x|x.head.clone()).unwrap_or_else(||"0".repeat(64));
 let body=format!("SAPPHON319ANCHOR|1|rows={}|head={tip}|custody=CALLER_RETAINED_UNVERIFIED|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",rows.len());
 Ok(format!("{body}ANCHOR_SHA256|{}\n",sha(body.as_bytes())?))
}
fn append(dir:&Path,rows:&[Entry],line:&str)->Result<(),String>{
 let path=dir.join("custody-receipt-pairs.log");
 let mut f=if rows.is_empty(){OpenOptions::new().create_new(true).write(true).open(path).map_err(|_|"CREATE_COLLISION_HOLD")?}
 else{OpenOptions::new().append(true).open(path).map_err(|_|"APPEND_OPEN_HOLD")?};
 f.write_all(line.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|"LEDGER_SYNC_HOLD")?;
 File::open(dir).and_then(|d|d.sync_all()).map_err(|_|"DIRECTORY_SYNC_HOLD".to_owned())
}
fn compare318(a:&[String])->Result<(),String>{
 // a = full process args: append <registry> <expected_head> <rust318> <rust317> <freeze> <rust315> <rot> <rot_tip> <rust316> <challenge_reg> <challenge_tip> <nonce> <receiptA> <sigA> <pubA> <pinA> <receiptB> <sigB> <pubB> <pinB>
 let o=Command::new(&a[4]).arg("compare").args(&a[5..21]).output().map_err(|_|"NATIVE318_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("NATIVE318_SIGNED_PAIR_OR_ANCESTRY_REJECTED_HOLD".into());}
 let text=String::from_utf8(o.stdout).map_err(|_|"NATIVE318_UTF8_HOLD")?;
 if text.lines().count()!=1||!text.starts_with("SAPPHON318|1|classification=")||
 !["|signatures=VALID_ED25519_TWO|","|independent_authentication=UNVERIFIED|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|"].iter().all(|t|text.contains(t)){
  return Err("NATIVE318_SECURITY_FIELDS_HOLD".into());
 }
 let valid=["TWO_VALID_SOURCE_OWNED_SIGNATURES_UNVERIFIED_HOLD","SHARED_SIGNING_KEY_NO_INDEPENDENCE_HOLD","DUPLICATE_CONTROLLER_LABEL_NO_INDEPENDENCE_HOLD"];
 if !field(&text,"classification").is_some_and(|c|valid.contains(&c))||field(&text,"challenge")!=Some(a[12].as_str()){
  return Err("NATIVE318_CLASS_OR_NONCE_HOLD".into());
 }
 let expected=[("frozen_dual_ledger_sha256",sha(&read(Path::new(&a[6]),2048)?)?),
  ("public_key_a_sha256",sha(&read(Path::new(&a[15]),8192)?)?),
  ("public_key_b_sha256",sha(&read(Path::new(&a[19]),8192)?)?),
  ("receipt_a_sha256",sha(&read(Path::new(&a[13]),2048)?)?),
  ("receipt_b_sha256",sha(&read(Path::new(&a[17]),2048)?)?)];
 if expected.iter().any(|(key,value)|field(&text,key)!=Some(value.as_str())){
  return Err("NATIVE318_DIGEST_BINDING_HOLD".into());
 }
 Ok(())
}
fn operate(a:&[String])->Result<String,String>{
 match (a.get(1).map(String::as_str),a.len()){
  (Some("append"),21)=>{
   let dir=Path::new(&a[2]);let _guard=Guard::acquire(dir)?;
   let rows=history(dir)?;
   let current=rows.last().map(|e|e.head.clone()).unwrap_or_else(||"0".repeat(64));
   if !h64(&a[3])||a[3]!=current{return Err("EXPECTED_RECEIPT_HIGHWATER_STALE_HOLD".into());}
   if !h64(&a[12]){return Err("CHALLENGE_FORMAT_HOLD".into());}
   if rows.iter().any(|r|r.challenge==a[12]){return Err("HISTORICAL_CHALLENGE_REPLAY_HOLD".into());}
   if rows.len()>=1024{return Err("LEDGER_CAPACITY_HOLD".into());}
   if sha(&read(Path::new(&a[15]),8192)?)?!=a[16]||sha(&read(Path::new(&a[19]),8192)?)?!=a[20]{
    return Err("PINNED_PUBLIC_KEY_REPLACED_HOLD".into());
   }
   compare318(a)?;
   let freeze=sha(&read(Path::new(&a[6]),2048)?)?;
   let ka=sha(&read(Path::new(&a[15]),8192)?)?;let kb=sha(&read(Path::new(&a[19]),8192)?)?;
   let ra=sha(&read(Path::new(&a[13]),2048)?)?;let rb=sha(&read(Path::new(&a[17]),2048)?)?;
   let sa=sha(&read(Path::new(&a[14]),64)?)?;let sb=sha(&read(Path::new(&a[18]),64)?)?;
   let line=row(rows.len()+1,&a[12],&freeze,&ka,&kb,&ra,&rb,&sa,&sb,&current)?;
   append(dir,&rows,&line)?;
   Ok(format!("SAPPHON319|1|record=VERIFIED_SOURCE_OWNED_PAIR_RETAINED|rows={}|head={}|challenge={}|frozen_dual_ledger_sha256={freeze}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len()+1,line.trim().rsplit('|').next().unwrap_or("NONE"),a[12]))
  },
  (Some("audit"),3)|(Some("audit"),4)=>{
   let dir=Path::new(&a[2]);let _guard=Guard::acquire(dir)?;let rows=history(dir)?;
   let head=rows.last().map(|e|e.head.clone()).unwrap_or_else(||"0".repeat(64));
   if a.len()==4&&a[3]!=head{return Err("EXPECTED_RECEIPT_HIGHWATER_STALE_HOLD".into());}
   Ok(format!("SAPPHON319|1|audit=VALID_SOURCE_OWNED|rows={}|head={head}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len()))
  },
  (Some("capture"),4) if a[3]=="stdout"=>{
   let _guard=Guard::acquire(Path::new(&a[2]))?;
   Ok(anchor(&history(Path::new(&a[2]))?)?.trim_end().into())
  },
  (Some("readback"),4)=>{
   let _guard=Guard::acquire(Path::new(&a[2]))?;
   let rows=history(Path::new(&a[2]))?;
   if read(Path::new(&a[3]),2048)?!=anchor(&rows)?.as_bytes(){return Err("DETACHED_RECEIPT_HIGHWATER_MISMATCH_HOLD".into());}
   Ok(format!("SAPPHON319|1|readback=EXACT_SOURCE_OWNED|rows={}|head={}|independent_authentication=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",rows.len(),rows.last().map(|x|x.head.clone()).unwrap_or_else(||"0".repeat(64))))
  },
  _=>Err("USAGE append <registry> <expected_head64> <rust318> <rust317> <freeze> <rust315> <rotation_registry> <rotation_anchor> <rust316> <challenge_registry> <challenge_anchor> <nonce64> <receiptA> <sigA> <pubA> <pinA> <receiptB> <sigB> <pubB> <pinB> | audit <registry> [head] | capture <registry> stdout | readback <registry> <anchor>".into())
 }
}
fn main(){let args:Vec<_>=env::args().collect();match operate(&args){Ok(v)=>println!("{v}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn known_hash(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn hex_gate(){assert!(h64(&"f".repeat(64)));assert!(!h64("f"));}
 #[test]fn pair_row_format(){let r=row(1,&"a".repeat(64),&"b".repeat(64),&"c".repeat(64),&"d".repeat(64),&"e".repeat(64),&"f".repeat(64),&"1".repeat(64),&"2".repeat(64),&"0".repeat(64)).unwrap();assert_eq!(r.trim().split('|').count(),13);}
}
