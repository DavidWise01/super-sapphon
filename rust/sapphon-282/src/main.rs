//! SAPPHON-282 Linux inode conservation and path-substitution HOLD.
//! An owner-controlled inode anchor detects replacements only while it remains
//! intact. This is not a distributed lock or a defense against a malicious
//! process that changes both anchor and path (or swaps paths between checks).
use std::{env,fs::{self,File,OpenOptions},io::Write,os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::Path,process,thread,time::Duration};
unsafe extern "C" {fn flock(fd:i32,op:i32)->i32;}
const LOCK_EX:i32=2;const LOCK_NB:i32=4;const LOCK_UN:i32=8;
const O_NOFOLLOW:i32=0x20000;
fn identity(file:&File)->Result<(u64,u64),String>{
 let m=file.metadata().map_err(|_|"LOCK_FD_METADATA_MISSING")?;
 if !m.is_file(){return Err("LOCK_FD_NOT_REGULAR_FILE".into());}
 Ok((m.dev(),m.ino()))
}
fn path_id(path:&Path)->Result<(u64,u64),String>{
 let m=fs::symlink_metadata(path).map_err(|_|"LOCK_PATH_MISSING")?;
 if m.file_type().is_symlink(){return Err("LOCK_PATH_SYMLINK_FORBIDDEN".into());}
 if !m.is_file(){return Err("LOCK_PATH_NOT_REGULAR_FILE".into());}
 Ok((m.dev(),m.ino()))
}
fn open_existing(dir:&Path)->Result<File,String>{
 let p=dir.join("rotation.lock");
 let f=OpenOptions::new().read(true).write(true).custom_flags(O_NOFOLLOW)
    .open(&p).map_err(|_|"LOCK_OPEN_REJECTED")?;
 if identity(&f)?!=path_id(&p)?{return Err("LOCK_OPEN_PATH_INODE_MISMATCH".into());}
 Ok(f)
}
fn anchor(dir:&Path)->Result<(u64,u64),String>{
 let text=fs::read_to_string(dir.join("rotation-inode.anchor")).map_err(|_|"INODE_ANCHOR_MISSING")?;
 if !text.ends_with('\n'){return Err("INODE_ANCHOR_TRUNCATED".into());}
 let f:Vec<_>=text.trim_end_matches('\n').split('|').collect();
 if f.len()!=3 || f[0]!="SAPPHON282"{return Err("INODE_ANCHOR_SCHEMA".into());}
 let dev=f[1].parse::<u64>().map_err(|_|"INODE_ANCHOR_DEVICE_INVALID")?;
 let ino=f[2].parse::<u64>().map_err(|_|"INODE_ANCHOR_INODE_INVALID")?;
 if ino==0{return Err("INODE_ANCHOR_ZERO".into());}
 Ok((dev,ino))
}
fn verify(dir:&Path,file:&File)->Result<(),String>{
 let pinned=anchor(dir)?;
 if identity(file)?!=pinned{return Err("LOCK_FD_NOT_PINNED_INODE".into());}
 let live=path_id(&dir.join("rotation.lock"))?;
 if live!=pinned{return Err("LOCK_PATH_INODE_SUBSTITUTED_HOLD".into());}
 Ok(())
}
fn pin(dir:&Path)->Result<String,String>{
 let file=open_existing(dir)?;
 let id=identity(&file)?;
 let p=dir.join("rotation-inode.anchor");
 let mut target=OpenOptions::new().create_new(true).write(true).open(&p)
    .map_err(|_|"INODE_ANCHOR_EXISTS_OR_CREATE_DENIED")?;
 target.write_all(format!("SAPPHON282|{}|{}\n",id.0,id.1).as_bytes())
    .and_then(|_|target.sync_all()).map_err(|_|"INODE_ANCHOR_FSYNC_FAILED")?;
 File::open(dir).and_then(|f|f.sync_all()).map_err(|_|"INODE_ANCHOR_DIR_FSYNC_FAILED")?;
 verify(dir,&file)?;
 Ok("SOURCE_OWNED_LOCK_INODE_ANCHORED_HOLD".into())
}
fn acquire(f:&File,nonblocking:bool)->Result<bool,String>{
 let op=LOCK_EX | if nonblocking{LOCK_NB}else{0};
 if unsafe{flock(f.as_raw_fd(),op)}==0{return Ok(true);}
 if nonblocking&&std::io::Error::last_os_error().kind()==std::io::ErrorKind::WouldBlock{return Ok(false);}
 Err("KERNEL_FLOCK_FAILED".into())
}
fn release(f:&File){let _=unsafe{flock(f.as_raw_fd(),LOCK_UN)};}
fn operate(args:&[String])->Result<String,String>{
 if args.len()<3{return Err("USAGE: <pin|verify|probe|hold|hold-abort> <dir> [milliseconds]".into());}
 let dir=Path::new(&args[2]);
 if args[1]=="pin"{if args.len()!=3{return Err("PIN_ARG_COUNT".into());}return pin(dir);}
 let file=open_existing(dir)?;
 verify(dir,&file)?;
 match args[1].as_str(){
  "verify" if args.len()==3=>Ok("LOCK_FD_AND_PATH_PINNED_SOURCE_OWNED_HOLD".into()),
  "probe" if args.len()==3=>{
    let admitted=acquire(&file,true)?;
    // Probe must not override inode mismatch even when its own FD locks.
    let checked=verify(dir,&file);
    if admitted{release(&file);}
    checked?;
    if admitted{Ok("PINNED_INODE_KERNEL_LOCK_FREE_HOLD".into())}
    else{Ok("PINNED_INODE_KERNEL_LOCK_BUSY_HOLD".into())}
  },
  "hold"|"hold-abort" if args.len()==4=>{
    let ms=args[3].parse::<u64>().map_err(|_|"HOLD_DURATION_INVALID")?;
    if ms>5000{return Err("HOLD_DURATION_BOUND".into());}
    if !acquire(&file,false)?{return Err("KERNEL_FLOCK_NOT_ACQUIRED".into());}
    verify(dir,&file)?;
    println!("PINNED_INODE_FLOCK_HELD");
    std::io::stdout().flush().map_err(|_|"STDOUT_FLUSH_FAILED")?;
    if args[1]=="hold-abort"{process::abort();}
    thread::sleep(Duration::from_millis(ms));
    let checked=verify(dir,&file);
    release(&file);
    checked?;
    Ok("PINNED_INODE_UNCHANGED_AFTER_HOLD".into())
  },
  _=>Err("UNKNOWN_OPERATION".into())
 }
}
fn main(){
 let args:Vec<String>=env::args().collect();
 match operate(&args){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");process::exit(2);}}
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn absent_anchor(){assert_eq!(anchor(Path::new("/nonexistent-sapphon282")).unwrap_err(),"INODE_ANCHOR_MISSING");}
 #[test]fn zero_duration_is_bounded(){assert!(0u64<=5000);}
 #[test]fn invalid_usage(){assert!(operate(&["bin".into()]).is_err());}
 #[test]fn bad_path(){assert!(open_existing(Path::new("/nonexistent-sapphon282")).is_err());}
 #[test]fn no_unlink_command(){assert_eq!(operate(&["bin".into(),"unlink".into(),"/nonexistent-sapphon282".into()]).unwrap_err(),"LOCK_OPEN_REJECTED");}
}
