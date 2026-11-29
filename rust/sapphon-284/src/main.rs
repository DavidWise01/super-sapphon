//! SAPPHON-284: source-owned one-transaction intent, acknowledgement and HOLD.
//! Intent and attempt markers are synchronized before invoking native 283;
//! failures are never retried or automatically repaired. Not external custody.
use std::{env,fs::{File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process::{self,Command,Stdio}};
unsafe extern "C"{fn flock(fd:i32, operation:i32)->i32;}
const EX:i32=2;const UN:i32=8;
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn digest(bytes:&[u8])->Result<String,String>{
    let mut proc=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped())
        .spawn().map_err(|e|format!("SHA256SUM_SPAWN:{e}"))?;
    proc.stdin.take().ok_or("SHA256SUM_STDIN")?.write_all(bytes).map_err(|e|e.to_string())?;
    let result=proc.wait_with_output().map_err(|e|format!("SHA256SUM_WAIT:{e}"))?;
    if !result.status.success(){return Err("SHA256SUM_FAILURE".into());}
    let string=String::from_utf8(result.stdout).map_err(|_|"SHA256SUM_UTF8")?;
    let token=string.split_whitespace().next().ok_or("SHA256SUM_EMPTY")?;
    if !hex64(token){return Err("SHA256SUM_BAD_DIGEST".into());}
    Ok(token.to_owned())
}
struct Lock(File);
impl Lock {
 fn acquire(dir:&Path)->Result<Self,String>{
    if !dir.is_dir(){return Err("INTENT_STATE_DIRECTORY_MISSING".into());}
    let file=OpenOptions::new().read(true).write(true).create(true).open(dir.join("intent.lock"))
       .map_err(|e|format!("INTENT_LOCK_OPEN:{e}"))?;
    if unsafe{flock(file.as_raw_fd(),EX)}!=0{return Err("INTENT_FLOCK_FAILED".into());}
    Ok(Self(file))
 }
}
impl Drop for Lock{fn drop(&mut self){let _=unsafe{flock(self.0.as_raw_fd(),UN)};}}
fn sync(dir:&Path)->Result<(),String>{
 File::open(dir).and_then(|f|f.sync_all()).map_err(|e|format!("DIR_FSYNC:{e}"))
}
fn once(dir:&Path,name:&str,bytes:&[u8])->Result<(),String>{
 let mut file=OpenOptions::new().create_new(true).write(true).open(dir.join(name))
     .map_err(|_|format!("IMMUTABLE_MARKER_EXISTS_OR_CREATE_FAILED:{name}"))?;
 file.write_all(bytes).and_then(|_|file.sync_all()).map_err(|e|format!("FILE_FSYNC:{e}"))?;
 sync(dir)
}
fn text(dir:&Path,name:&str)->Result<String,String>{
 let mut s=String::new();
 File::open(dir.join(name)).map_err(|_|format!("MISSING:{name}"))?
    .take(4097).read_to_string(&mut s).map_err(|_|format!("NON_UTF8:{name}"))?;
 if s.len()>4096{return Err(format!("FILE_SIZE_BOUND:{name}"));}
 if !s.ends_with('\n'){return Err(format!("TRUNCATED:{name}"));}
 Ok(s)
}
#[derive(Clone,Debug)]
struct Intent{old:String,new:String,receipt:String,head:String}
fn parse_intent(s:&str)->Result<Intent,String>{
 let f:Vec<_>=s.trim_end_matches('\n').split('|').collect();
 if f.len()!=6||f[0]!="SAPPHON284"||f[1]!="1"{return Err("INTENT_SCHEMA_INVALID".into());}
 if ![f[2],f[3],f[4],f[5]].iter().all(|x|hex64(x)){return Err("INTENT_DIGEST_INVALID".into());}
 if f[2]==f[3]{return Err("INTENT_SAME_KEY".into());}
 Ok(Intent{old:f[2].into(),new:f[3].into(),receipt:f[4].into(),head:f[5].into()})
}
fn ledger(dir:&Path)->Result<Vec<Vec<String>>,String>{
 let s=text(dir,"key-ledger.log")?;
 let lines:Vec<Vec<String>>=s.lines().map(|line|line.split('|').map(str::to_owned).collect()).collect();
 if lines.is_empty()||lines.len()>128{return Err("KEY_LEDGER_BOUND".into());}
 if lines.iter().any(|line|line.len()!=7){return Err("KEY_LEDGER_SCHEMA".into());}
 Ok(lines)
}
fn verify_283(binary:&Path,dir:&Path,command:&str,args:&[&str])->Result<(),String>{
 let result=Command::new(binary).arg(command).arg(dir).args(args).output()
     .map_err(|e|format!("RUST283_SPAWN:{e}"))?;
 if !result.status.success(){
   return Err(format!("RUST283_{}_HOLD:{}",command,String::from_utf8_lossy(&result.stderr).trim()));
 }
 Ok(())
}
fn prepare(dir:&Path,binary:&Path,old:&str,new:&str,receipt:&str,old_receipt:&str)->Result<String,String>{
 let _lock=Lock::acquire(dir)?;
 if dir.join("transaction.intent").exists(){return Err("INTENT_ALREADY_EXISTS".into());}
 if ![old,new,receipt,old_receipt].iter().all(|x|hex64(x)){return Err("INTENT_ARGUMENT_NOT_HEX64".into());}
 if old==new{return Err("INTENT_REUSED_SIGNER".into());}
 verify_283(binary,dir,"audit",&[])?;
 verify_283(binary,dir,"claim",&[old,old_receipt,"new"])?;
 let lines=ledger(dir)?;
 let last=lines.last().ok_or("LEDGER_NO_HEAD")?;
 if last[3]!=old||last[4]!=old_receipt{return Err("INTENT_PARENT_NOT_ACTIVE".into());}
 if lines.iter().any(|line|line[3]==new){return Err("INTENT_SIGNER_ALREADY_USED".into());}
 let body=format!("SAPPHON284|1|{old}|{new}|{receipt}|{}\n",last[6]);
 once(dir,"transaction.intent",body.as_bytes())?;
 Ok("SOURCE_OWNED_TRANSACTION_INTENT_SYNCED_HOLD".into())
}
fn compare(dir:&Path,intent:&Intent)->Result<&'static str,String>{
 let rows=ledger(dir)?;
 let initial=rows.iter().position(|r|r[6]==intent.head).ok_or("INTENT_ANCESTOR_NOT_PRESENT")?;
 if rows[initial][3]!=intent.old{return Err("INTENT_ANCESTOR_KEY_MISMATCH".into());}
 if rows.len()==initial+1{return Ok("PENDING_NO_SUCCESSOR_ROW");}
 if rows.len()==initial+2{
    let next=&rows[initial+1];
    if next[2]==intent.old&&next[3]==intent.new&&next[4]==intent.receipt&&next[5]==intent.head{
        return Ok("MATCHING_SUCCESSOR_APPENDED");
    }
 }
 Err("CONFLICTING_OR_EXTRA_LEDGER_ROWS".into())
}
fn apply(dir:&Path,binary:&Path)->Result<String,String>{
 let _lock=Lock::acquire(dir)?;
 let raw=text(dir,"transaction.intent")?;
 let intent=parse_intent(&raw)?;
 if dir.join("transaction.ack").exists(){return Err("TRANSACTION_ALREADY_ACKNOWLEDGED".into());}
 if dir.join("transaction.attempt").exists(){return Err("TRANSACTION_ATTEMPT_REPLAY_BLOCKED".into());}
 // A durable marker forbids repeating an uncertain process invocation.
 once(dir,"transaction.attempt",format!("ATTEMPT|{}\n",digest(raw.as_bytes())?).as_bytes())?;
 if env::var("SAPPHON284_ABORT").as_deref()==Ok("after_attempt_before_writer"){process::abort();}
 if compare(dir,&intent)?!="PENDING_NO_SUCCESSOR_ROW"{return Err("ATTEMPT_PARENT_ALREADY_ADVANCED".into());}
 let result=Command::new(binary).arg("rotate").arg(dir)
     .args([&intent.old,&intent.new,&intent.receipt]).output()
     .map_err(|e|format!("RUST283_SPAWN:{e}"))?;
 if !result.status.success(){
   return Err(format!("WRITER_EXIT_UNCERTAIN_QUARANTINE:{}",String::from_utf8_lossy(&result.stderr).trim()));
 }
 if env::var("SAPPHON284_ABORT").as_deref()==Ok("after_writer_before_ack"){process::abort();}
 verify_283(binary,dir,"audit",&[])?;
 if compare(dir,&intent)?!="MATCHING_SUCCESSOR_APPENDED"{return Err("WRITER_RESULT_UNEXPECTED_QUARANTINE".into());}
 let marker=format!("SAPPHON284ACK|1|{}|{}\n",digest(raw.as_bytes())?,ledger(dir)?.last().unwrap()[6]);
 once(dir,"transaction.ack",marker.as_bytes())?;
 Ok("SOURCE_OWNED_TRANSACTION_ACK_SYNCED_HOLD".into())
}
fn inspect(dir:&Path,binary:&Path)->Result<String,String>{
 let _lock=Lock::acquire(dir)?;
 let raw=text(dir,"transaction.intent")?;
 let intent=parse_intent(&raw)?;
 verify_283(binary,dir,"audit",&[])?;
 let observed=compare(dir,&intent)?;
 if !dir.join("transaction.attempt").exists(){
    if observed!="PENDING_NO_SUCCESSOR_ROW"{return Err("NO_ATTEMPT_BUT_ROW_APPEARED_HOLD".into());}
    return Ok("PREPARED_NOT_ATTEMPTED_HOLD".into());
 }
 let attempt=text(dir,"transaction.attempt")?;
 if attempt!=format!("ATTEMPT|{}\n",digest(raw.as_bytes())?){return Err("ATTEMPT_DIGEST_MISMATCH_HOLD".into());}
 if !dir.join("transaction.ack").exists(){
    return Ok(match observed{
     "PENDING_NO_SUCCESSOR_ROW"=>"UNCERTAIN_ATTEMPT_NO_ROW_QUARANTINE_HOLD",
     "MATCHING_SUCCESSOR_APPENDED"=>"UNCERTAIN_APPENDED_ROW_NO_ACK_QUARANTINE_HOLD",
     _=>"CONFLICTING_SUCCESSOR_QUARANTINE_HOLD"
    }.into());
 }
 let ack=text(dir,"transaction.ack")?;
 if observed!="MATCHING_SUCCESSOR_APPENDED"{return Err("ACK_WITHOUT_MATCHING_COMMIT_HOLD".into());}
 let expected=format!("SAPPHON284ACK|1|{}|{}\n",digest(raw.as_bytes())?,ledger(dir)?.last().unwrap()[6]);
 if ack!=expected{return Err("ACK_HASH_OR_COMMIT_MISMATCH_HOLD".into());}
 Ok("SOURCE_OWNED_COMMIT_ACK_VERIFIED_NO_EXTERNAL_CUSTODY_HOLD".into())
}
fn operate(args:&[String])->Result<String,String>{
 if args.len()<4{return Err("USAGE: prepare/apply/inspect <dir> <rust283> [args]".into());}
 let dir=Path::new(&args[2]);let binary=Path::new(&args[3]);
 match args[1].as_str(){
  "prepare" if args.len()==8=>prepare(dir,binary,&args[4],&args[5],&args[6],&args[7]),
  "apply" if args.len()==4=>apply(dir,binary),
  "inspect" if args.len()==4=>inspect(dir,binary),
  _=>Err("UNKNOWN_OPERATION_OR_ARGUMENTS".into())
 }
}
fn main(){let args:Vec<String>=env::args().collect();match operate(&args){Ok(x)=>println!("{x}"),Err(e)=>{eprintln!("HOLD:{e}");process::exit(2);}}}
#[cfg(test)]
mod tests{
use super::*;
#[test]fn parse_valid(){let s=format!("SAPPHON284|1|{}|{}|{}|{}\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64));assert_eq!(parse_intent(&s).unwrap().old,"a".repeat(64));}
#[test]fn reject_truncation(){assert!(parse_intent("SAPPHON284").is_err());}
#[test]fn reject_same_signer(){let x="a".repeat(64);assert_eq!(parse_intent(&format!("SAPPHON284|1|{x}|{x}|{x}|{x}\n")).unwrap_err(),"INTENT_SAME_KEY");}
#[test]fn reject_bad_hash(){assert_eq!(parse_intent("SAPPHON284|1|z|z|z|z\n").unwrap_err(),"INTENT_DIGEST_INVALID");}
#[test]fn sha_abc(){assert_eq!(digest(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
#[test]fn no_delete_command(){assert!(operate(&["bin".into(),"erase".into(),"x".into(),"y".into()]).is_err());}
}
