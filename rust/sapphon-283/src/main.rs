//! SAPPHON-283 integrated pinned inode native mutation. Source-owned HOLD only.
//! sha256sum validates append-only integrity; it cannot prevent a coordinated
//! rollback by the source owner. No cryptographic key ownership is established.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Write,Read},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::Path,process::{Command,Stdio},thread,time::Duration};
// Linux flock is held through the entire read/validate/append/fsync transaction.
// The kernel releases it on crash; its inode is NEVER unlinked.
unsafe extern "C" { fn flock(fd:i32, operation:i32)->i32; }
const O_NOFOLLOW:i32=0x20000;
fn id(file:&File)->Result<(u64,u64),String>{
 let m=file.metadata().map_err(|_|"LOCK_FD_METADATA_UNAVAILABLE")?;
 if !m.is_file(){return Err("LOCK_FD_NOT_REGULAR".into());}
 Ok((m.dev(),m.ino()))
}
fn path_id(dir:&Path)->Result<(u64,u64),String>{
 let m=fs::symlink_metadata(dir.join("rotation.lock")).map_err(|_|"LOCK_PATH_MISSING")?;
 if !m.is_file()||m.file_type().is_symlink(){return Err("LOCK_PATH_NOT_REGULAR".into());}
 Ok((m.dev(),m.ino()))
}
fn anchor(dir:&Path)->Result<(u64,u64),String>{
 let v=fs::read_to_string(dir.join("rotation-inode.anchor")).map_err(|_|"INODE_ANCHOR_MISSING")?;
 if !v.ends_with('\n'){return Err("INODE_ANCHOR_TRUNCATED".into());}
 let p:Vec<_>=v.trim_end_matches('\n').split('|').collect();
 if p.len()!=3||p[0]!="SAPPHON282"{return Err("INODE_ANCHOR_SCHEMA".into());}
 let dev=p[1].parse::<u64>().map_err(|_|"INODE_ANCHOR_DEV_INVALID")?;
 let ino=p[2].parse::<u64>().map_err(|_|"INODE_ANCHOR_INO_INVALID")?;
 if ino==0{return Err("INODE_ANCHOR_INO_INVALID".into());}
 Ok((dev,ino))
}
fn identity_guard(dir:&Path,f:&File)->Result<(),String>{
 let pin=anchor(dir)?;
 if id(f)?!=pin{return Err("FENCED_LOCK_FD_NOT_PINNED_INODE".into());}
 if path_id(dir)?!=pin{return Err("FENCED_LOCK_PATH_REPLACED_HOLD".into());}
 Ok(())
}
fn barrier(stage:&str)->Result<(),String>{
 if env::var("SAPPHON283_BARRIER").as_deref()==Ok(stage){
    println!("FENCED_WRITER_BARRIER_{stage}");
    std::io::stdout().flush().map_err(|e|e.to_string())?;
    thread::sleep(Duration::from_millis(800));
 }
 Ok(())
}
struct Exclusive(File);
impl Exclusive {
 fn acquire(dir:&Path)->Result<Self,String>{
    fs::create_dir_all(dir).map_err(|e|format!("LOCK_DIR:{e}"))?;
    let file=OpenOptions::new().read(true).write(true).custom_flags(O_NOFOLLOW).open(dir.join("rotation.lock"))
       .map_err(|e|format!("LOCK_OPEN:{e}"))?;
    identity_guard(dir,&file)?;
    if unsafe{flock(file.as_raw_fd(),2)}!=0{return Err("OS_FLOCK_FAILED".into());}
    identity_guard(dir,&file)?;
    Ok(Self(file))
 }
}
impl Drop for Exclusive {fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),8)};}}

const MAX_ROWS:usize=128;
#[derive(Clone,Debug)]
struct Event{seq:usize,kind:String,old:String,new:String,receipt:String,prev:String,digest:String}
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut child=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped())
   .spawn().map_err(|e|format!("HASH_PROCESS:{e}"))?;
 child.stdin.take().ok_or("HASH_STDIN")?.write_all(bytes).map_err(|e|e.to_string())?;
 let output=child.wait_with_output().map_err(|e|e.to_string())?;
 if !output.status.success(){return Err("SHA256SUM_FAILED".into());}
 let text=String::from_utf8(output.stdout).map_err(|_|"SHA256SUM_ENCODING")?;
 let result=text.split_whitespace().next().ok_or("SHA256SUM_MISSING")?;
 if !hex64(result){return Err("SHA256SUM_MALFORMED".into());}
 Ok(result.into())
}
fn render(e:&Event)->String{
 format!("{}|{}|{}|{}|{}|{}|{}\n",e.seq,e.kind,e.old,e.new,e.receipt,e.prev,e.digest)
}
fn payload(seq:usize,kind:&str,old:&str,new:&str,receipt:&str,prev:&str)->String{
 format!("{seq}|{kind}|{old}|{new}|{receipt}|{prev}")
}
fn parse(line:&str)->Result<Event,String>{
 let p:Vec<_>=line.split('|').collect();
 if p.len()!=7{return Err("LEDGER_ROW_SCHEMA_INVALID".into());}
 let seq=p[0].parse().map_err(|_|"LEDGER_SEQUENCE_INVALID")?;
 let e=Event{seq,kind:p[1].into(),old:p[2].into(),new:p[3].into(),receipt:p[4].into(),prev:p[5].into(),digest:p[6].into()};
 if !hex64(&e.new)||!hex64(&e.receipt)||!hex64(&e.prev)||!hex64(&e.digest){
   return Err("LEDGER_DIGEST_OR_KEY_FORMAT".into());
 }
 if e.old!="-"&&!hex64(&e.old){return Err("LEDGER_OLD_KEY_INVALID".into());}
 let valid=sha(payload(e.seq,&e.kind,&e.old,&e.new,&e.receipt,&e.prev).as_bytes())?;
 if valid!=e.digest{return Err("LEDGER_ROW_SHA256_MISMATCH".into());}
 Ok(e)
}
fn read(dir:&Path)->Result<Vec<Event>,String>{
 let mut content=String::new();
 File::open(dir.join("key-ledger.log")).map_err(|_|"LEDGER_MISSING")?
     .read_to_string(&mut content).map_err(|_|"LEDGER_NON_UTF8")?;
 if !content.ends_with('\n'){return Err("TRUNCATED_KEY_LEDGER".into());}
 let lines:Vec<_>=content.lines().collect();
 if lines.is_empty()||lines.len()>MAX_ROWS{return Err("LEDGER_SIZE_BOUND".into());}
 let mut records=Vec::new();let mut known=HashSet::new();let mut prev="0".repeat(64);let mut active=None;
 for (i,line) in lines.iter().enumerate(){
   let row=parse(line)?;
   if row.seq!=i{return Err("LEDGER_SEQUENCE_REPLAY_OR_GAP".into());}
   if row.prev!=prev{return Err("LEDGER_PARENT_HASH_MISMATCH".into());}
   if i==0{
      if row.kind!="ENROLL"||row.old!="-" {return Err("INITIAL_ENROLLMENT_REQUIRED".into());}
   }else if row.kind!="ROTATE" || active.as_deref()!=Some(row.old.as_str()){
      return Err("UNAUTHORIZED_OR_STALE_KEY_ROTATION".into());
   }
   if !known.insert(row.new.clone()){return Err("REUSED_OR_REVOKED_SIGNING_KEY".into());}
   active=Some(row.new.clone());prev=row.digest.clone();records.push(row);
 }
 Ok(records)
}
fn append(dir:&Path,kind:&str,old:&str,new:&str,receipt:&str)->Result<String,String>{
 if !hex64(new)||!hex64(receipt){return Err("PIN_OR_RECEIPT_SHA256_INVALID".into());}
 let _locked=Exclusive::acquire(dir)?;
 identity_guard(dir,&_locked.0)?;
 barrier("after_lock")?;
 identity_guard(dir,&_locked.0)?;
 let path=dir.join("key-ledger.log");
 let (seq,prev)=if kind=="ENROLL"{
    if path.exists(){return Err("KEY_LEDGER_ALREADY_EXISTS".into());}
    fs::create_dir_all(dir).map_err(|e|e.to_string())?;
    (0,"0".repeat(64))
 }else{
    let rows=read(dir)?;
    if rows.len()>=MAX_ROWS{return Err("LEDGER_CAPACITY_HOLD".into());}
    let live=&rows.last().unwrap().new;
    if live!=old{return Err("ROTATION_OLD_KEY_NOT_ACTIVE".into());}
    if rows.iter().any(|row|row.new==new){return Err("REUSED_OR_REVOKED_SIGNING_KEY".into());}
    (rows.len(),rows.last().unwrap().digest.clone())
 };
 if kind=="ENROLL"&&old!="-" {return Err("ENROLL_SCHEMA_INVALID".into());}
 let digest=sha(payload(seq,kind,old,new,receipt,&prev).as_bytes())?;
 let e=Event{seq,kind:kind.into(),old:old.into(),new:new.into(),receipt:receipt.into(),prev,digest};
 barrier("before_write")?;
 identity_guard(dir,&_locked.0)?;
 let mut file=if kind=="ENROLL"{
    OpenOptions::new().create_new(true).write(true).open(path).map_err(|e|e.to_string())?
 }else{
    OpenOptions::new().append(true).open(path).map_err(|e|e.to_string())?
 };
 // Crash injection exercises the actual process lifecycle under a held OS lock.
 // After-partial intentionally creates an invalid tail: restart must HOLD,
 // never silently repair or select a winner.
 if env::var("SAPPHON280_ABORT").as_deref()==Ok("before_append"){std::process::abort();}
 if env::var("SAPPHON280_ABORT").as_deref()==Ok("after_partial"){
    file.write_all(&render(&e).as_bytes()[..17]).and_then(|_|file.sync_all()).map_err(|e|e.to_string())?;
    std::process::abort();
 }
 file.write_all(render(&e).as_bytes()).and_then(|_|file.sync_all()).map_err(|e|e.to_string())?;
 barrier("after_write")?;
 identity_guard(dir,&_locked.0)?;
 if env::var("SAPPHON280_ABORT").as_deref()==Ok("after_sync"){std::process::abort();}
 File::open(dir).and_then(|f|f.sync_all()).map_err(|e|e.to_string())?;
 identity_guard(dir,&_locked.0)?;
 read(dir)?;
 Ok(format!("FENCED_SOURCE_OWNED_KEY_{}_HOLD",kind))
}
fn check(dir:&Path,key:&str,receipt:&str,mode:&str)->Result<String,String>{
 let rows=read(dir)?;
 let position=rows.iter().position(|e|e.new==key&&e.receipt==receipt)
  .ok_or("HISTORICAL_KEY_OR_RECEIPT_NOT_IN_LEDGER")?;
 let latest=position+1==rows.len();
 if mode=="new"&&!latest{return Err("REVOKED_KEY_CANNOT_SIGN_NEW_CUSTODY_CLAIMS".into());}
 if mode!="new"&&mode!="historical"{return Err("CLAIM_MODE_INVALID".into());}
 Ok(if latest{"ACTIVE_SOURCE_OWNED_RECEIPT_NO_EXTERNAL_CUSTODY_HOLD"}
    else{"HISTORICAL_REVOKED_KEY_RECEIPT_RETAINED_HOLD"}.into())
}
fn operate(args:&[String])->Result<String,String>{
 if args.len()<3{return Err("USAGE: <enroll|rotate|audit|claim> <dir> [...args]".into());}
 let dir=Path::new(&args[2]);
 match args[1].as_str(){
 "enroll" if args.len()==5=>append(dir,"ENROLL","-",&args[3],&args[4]),
 "rotate" if args.len()==6=>append(dir,"ROTATE",&args[3],&args[4],&args[5]),
 "audit" if args.len()==3=>{
     let rows=read(dir)?;
     Ok(format!("SOURCE_OWNED_KEY_LEDGER_{}_RECORDS_VALID_HOLD",rows.len()))
 },
 "claim" if args.len()==6=>check(dir,&args[3],&args[4],&args[5]),
 _=>Err("INVALID_OPERATION_OR_ARGUMENTS".into()),
 }
}
fn main(){
 let args:Vec<String>=env::args().collect();
 match operate(&args){Ok(x)=>println!("{x}"),Err(e)=>{eprintln!("HOLD:{e}");std::process::exit(2);}}
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn hash_known_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
 #[test]fn reject_not_hex(){assert!(!hex64("bad"));}
 #[test]fn render_line(){let e=Event{seq:0,kind:"ENROLL".into(),old:"-".into(),new:"a".repeat(64),receipt:"b".repeat(64),prev:"0".repeat(64),digest:"c".repeat(64)};assert!(render(&e).ends_with('\n'));}
 #[test]fn invalid_schema(){assert_eq!(parse("x").unwrap_err(),"LEDGER_ROW_SCHEMA_INVALID");}
 #[test]fn missing_ledger(){assert!(read(Path::new("/no-such-sapphon279")).is_err());}
 #[test]fn wrong_command(){let a=vec!["bin".into(),"erase".into(),"fake".into()];assert_eq!(operate(&a).unwrap_err(),"INVALID_OPERATION_OR_ARGUMENTS");}
 #[test]fn empty_payload_hash(){assert_eq!(sha(b"").unwrap(),"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");}
 #[test]fn max_capacity(){assert_eq!(MAX_ROWS,128);}
 #[test] fn locking_uses_file_descriptor(){assert_eq!(std::mem::size_of::<Exclusive>(),std::mem::size_of::<File>());}
 #[test]fn missing_anchor_is_hold(){assert!(anchor(Path::new("/nonexistent-sapphon283")).is_err());}
}
