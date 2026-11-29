//! SAPPHON-281: Linux lock ownership and PID-starttime diagnostics.
//! flock(2) is the admission authority, NOT process metadata. Never unlink
//! a potentially contended lockfile; no external custodian is authenticated.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},os::fd::AsRawFd,path::Path,process,time::Duration,thread};
unsafe extern "C" { fn flock(fd:i32,op:i32)->i32; }
const LOCK_EX:i32=2;const LOCK_NB:i32=4;const LOCK_UN:i32=8;
fn open(dir:&Path)->Result<File,String>{
    if !dir.is_dir(){return Err("STATE_DIRECTORY_MISSING".into());}
    OpenOptions::new().create(true).read(true).write(true).open(dir.join("rotation.lock"))
       .map_err(|e|format!("LOCK_OPEN_FAILED:{e}"))
}
fn starttime(pid:u32)->Option<u64>{
    // Linux /proc/PID/stat field 22; parse after final ')' to tolerate spaces
    // and parentheses inside the process name (comm).
    let stat=fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close=stat.rfind(')')?;
    let fields:Vec<_>=stat[close+1..].split_whitespace().collect();
    fields.get(19)?.parse().ok()
}
fn owner_metadata(dir:&Path)->Result<String,String>{
    let path=dir.join("rotation-owner.observed");
    let mut s=String::new();
    match File::open(path){
        Ok(mut f)=>{f.read_to_string(&mut s).map_err(|_|"OWNER_METADATA_NON_UTF8")?;}
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok("OWNER_METADATA_ABSENT".into()),
        Err(_)=>return Err("OWNER_METADATA_READ_FAILURE".into())
    }
    if !s.ends_with('\n'){return Ok("OWNER_METADATA_TRUNCATED_UNTRUSTED".into());}
    let fields:Vec<_>=s.trim_end_matches('\n').split('|').collect();
    if fields.len()!=3||fields[0]!="SAPPHON281"{return Ok("OWNER_METADATA_SCHEMA_UNTRUSTED".into());}
    let pid=match fields[1].parse::<u32>(){Ok(x) if x>0=>x,_=>return Ok("OWNER_METADATA_PID_INVALID".into())};
    let old=match fields[2].parse::<u64>(){Ok(x)=>x,Err(_)=>return Ok("OWNER_METADATA_BIRTH_INVALID".into())};
    match starttime(pid){
        None=>Ok("OWNER_METADATA_PID_NOT_LIVE".into()),
        Some(current) if current!=old=>Ok("OWNER_METADATA_PID_REUSED_OR_BIRTH_MISMATCH".into()),
        Some(_)=>Ok("OWNER_METADATA_PROCESS_EXISTS_UNTRUSTED".into())
    }
}
fn write_owner(dir:&Path)->Result<(),String>{
    let pid=process::id();
    let start=starttime(pid).ok_or("PROCESS_STARTTIME_UNAVAILABLE")?;
    let temp=dir.join("rotation-owner.observed.pending");
    if temp.exists(){return Err("OWNER_PENDING_METADATA_HOLD".into());}
    let mut file=OpenOptions::new().write(true).create_new(true).open(&temp).map_err(|e|format!("OWNER_TEMP_CREATE:{e}"))?;
    file.write_all(format!("SAPPHON281|{pid}|{start}\n").as_bytes())
        .and_then(|_|file.sync_all()).map_err(|e|format!("OWNER_FSYNC:{e}"))?;
    fs::rename(temp,dir.join("rotation-owner.observed")).map_err(|e|format!("OWNER_RENAME:{e}"))?;
    File::open(dir).and_then(|f|f.sync_all()).map_err(|e|format!("OWNER_DIR_FSYNC:{e}"))?;
    Ok(())
}
fn acquire(file:&File,nonblocking:bool)->Result<bool,String>{
    let op=LOCK_EX|(if nonblocking{LOCK_NB}else{0});
    if unsafe{flock(file.as_raw_fd(),op)}==0{return Ok(true);}
    if nonblocking{
        let e=std::io::Error::last_os_error();
        if e.kind()==std::io::ErrorKind::WouldBlock{return Ok(false);}
    }
    Err("FLOCK_KERNEL_ERROR".into())
}
fn release(file:&File){let _=unsafe{flock(file.as_raw_fd(),LOCK_UN)};}
fn run(args:&[String])->Result<String,String>{
    if args.len()<3{return Err("USAGE: <probe|hold|hold-abort|hold-delay> <existing-ledger-directory> [delay_ms]".into());}
    let dir=Path::new(&args[2]);let file=open(dir)?;
    match args[1].as_str(){
      "probe"=>{
        let admitted=acquire(&file,true)?;
        let observation=owner_metadata(dir)?;
        if admitted{
            release(&file);
            Ok(format!("KERNEL_LOCK_FREE_SOURCE_OWNED_HOLD|{observation}"))
        }else{
            Ok(format!("KERNEL_LOCK_BUSY_NO_ADMISSION|{observation}"))
        }
      },
      "hold"|"hold-abort"|"hold-delay"=>{
        if !acquire(&file,false)?{return Err("FLOCK_ACQUIRE_FAILED".into());}
        write_owner(dir)?;
        println!("KERNEL_FLOCK_ACQUIRED_PROCESS_LIVE");
        std::io::stdout().flush().map_err(|e|e.to_string())?;
        match args[1].as_str(){
            "hold"=>thread::sleep(Duration::from_millis(450)),
            "hold-delay"=>{
                if args.len()!=4{return Err("DELAY_ARGUMENT_REQUIRED".into());}
                let ms=args[3].parse::<u64>().map_err(|_|"DELAY_INVALID")?;
                if ms>5000{return Err("DELAY_BOUNDED".into());}
                thread::sleep(Duration::from_millis(ms));
            },
            _=>process::abort()
        }
        release(&file);
        Ok("KERNEL_LOCK_RELEASED_SOURCE_OWNED_HOLD".into())
      },
      _=>Err("UNKNOWN_COMMAND".into())
    }
}
fn main(){
    let a:Vec<String>=env::args().collect();
    match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");process::exit(2);}}
}
#[cfg(test)]
mod tests{
use super::*;
#[test] fn stat_starttime_self(){assert!(starttime(process::id()).is_some());}
#[test] fn invalid_pid(){assert_eq!(starttime(0),None);}
#[test] fn nonexistent_dir(){assert!(open(Path::new("/no-such-sapphon281")).is_err());}
#[test] fn bad_usage(){assert!(run(&["x".into()]).is_err());}
#[test] fn unknown_operation_requires_dir(){assert!(run(&["x".into(),"probe".into(),"/no-such-sapphon281".into()]).is_err());}
}
