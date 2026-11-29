//! SAPPHON-275 native process persistence and fail-closed forensic HOLD.
//! No external custody or cryptographic signature is claimed. CRC32 detects
//! accidental corruption and fixture tampering; it is NOT an attacker-proof MAC.
use std::{env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf}};
const MAGIC: &[u8;8]=b"SPH275\0\0";
const LEN:usize=8+8+8+32+4;
const MAX_ROWS:usize=1024;
#[derive(Clone,Debug,PartialEq,Eq)]
struct Record{counter:u64,parent:u64,nonce:[u8;32]}
fn crc32(bytes:&[u8])->u32 {
    let mut crc=!0u32;
    for &b in bytes {crc^=b as u32;for _ in 0..8 {crc=(crc>>1)^if crc&1==1{0xedb8_8320}else{0};}}
    !crc
}
fn encode(r:&Record)->[u8;LEN] {
    let mut b=[0u8;LEN];
    b[0..8].copy_from_slice(MAGIC);
    b[8..16].copy_from_slice(&r.counter.to_le_bytes());
    b[16..24].copy_from_slice(&r.parent.to_le_bytes());
    b[24..56].copy_from_slice(&r.nonce);
    let crc=crc32(&b[..56]);
    b[56..60].copy_from_slice(&crc.to_le_bytes());
    b
}
fn decode(bytes:&[u8])->Result<Record,String>{
    if bytes.len()!=LEN{return Err("TRUNCATED_RECORD".into());}
    if &bytes[..8]!=MAGIC{return Err("MAGIC_INVALID".into());}
    let crc=u32::from_le_bytes(bytes[56..60].try_into().unwrap());
    if crc!=crc32(&bytes[..56]){return Err("CRC_MISMATCH".into());}
    Ok(Record{
      counter:u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
      parent:u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
      nonce:bytes[24..56].try_into().unwrap(),
    })
}
fn parse_hex(s:&str)->Result<[u8;32],String>{
    if s.len()!=64{return Err("NONCE_NOT_HEX64".into());}
    let mut b=[0u8;32];
    for i in 0..32 {
        b[i]=u8::from_str_radix(&s[2*i..2*i+2],16).map_err(|_|"NONCE_NOT_HEX64")?;
    }
    Ok(b)
}
fn read_journal(dir:&Path)->Result<Vec<Record>,String>{
    let data=fs::read(dir.join("journal.bin")).map_err(|_|"JOURNAL_MISSING")?;
    if data.len()%LEN!=0{return Err("TRUNCATED_JOURNAL".into());}
    if data.is_empty()||data.len()/LEN>MAX_ROWS{return Err("JOURNAL_COUNT_BOUND".into());}
    let mut rows=Vec::new();
    for chunk in data.chunks_exact(LEN){
       let r=decode(chunk)?;
       if let Some(last)=rows.last(){
           let last:&Record=last;
           if r.counter!=last.counter.checked_add(1).ok_or("COUNTER_OVERFLOW")?
              ||r.parent!=last.counter{return Err("CHAIN_COUNTER_DISCONTINUITY".into());}
           if rows.iter().any(|v:&Record|v.nonce==r.nonce){return Err("NONCE_REPLAY".into());}
       } else if r.counter!=0||r.parent!=0{return Err("GENESIS_INVALID".into());}
       rows.push(r);
    }
    Ok(rows)
}
fn read_highwater(dir:&Path)->Result<u64,String>{
    let text=fs::read_to_string(dir.join("highwater")).map_err(|_|"HIGHWATER_MISSING")?;
    if !text.ends_with('\n')||text.trim().is_empty(){return Err("HIGHWATER_MALFORMED".into());}
    text.trim().parse::<u64>().map_err(|_|"HIGHWATER_MALFORMED".into())
}
fn inspect(dir:&Path)->Result<u64,String>{
    let rows=read_journal(dir)?;
    let latest=rows.last().unwrap().counter;
    let high=read_highwater(dir)?;
    if high<latest{return Err("JOURNAL_AHEAD_OF_RETAINED_HIGHWATER".into());}
    if high>latest{return Err("RETAINED_HIGHWATER_AHEAD_OF_JOURNAL".into());}
    // A self-owned consistent snapshot may still have been rolled back whole.
    Ok(latest)
}
fn sync_dir(dir:&Path)->Result<(),String>{
    File::open(dir).and_then(|f|f.sync_all()).map_err(|e|format!("DIR_SYNC:{e}"))
}
fn write_highwater(dir:&Path,n:u64)->Result<(),String>{
    let temp=dir.join("highwater.pending");
    {let mut f=OpenOptions::new().write(true).create_new(true).open(&temp)
       .map_err(|e|format!("PENDING_FILE:{e}"))?;
      f.write_all(format!("{n}\n").as_bytes()).map_err(|e|e.to_string())?;
      f.sync_all().map_err(|e|format!("HIGHWATER_FSYNC:{e}"))?;
    }
    fs::rename(temp,dir.join("highwater")).map_err(|e|format!("RENAME:{e}"))?;
    sync_dir(dir)
}
fn init(dir:&Path,nonce:[u8;32])->Result<(),String>{
    fs::create_dir(dir).map_err(|e|e.to_string())?;
    // No overwrite: never reset a prior state by accidental init.
    if dir.join("journal.bin").exists() || dir.join("highwater").exists(){
        return Err("INITIALIZED_STATE_EXISTS".into());
    }
    let mut f=OpenOptions::new().write(true).create_new(true).open(dir.join("journal.bin"))
       .map_err(|e|e.to_string())?;
    f.write_all(&encode(&Record{counter:0,parent:0,nonce})).map_err(|e|e.to_string())?;
    f.sync_all().map_err(|e|format!("JOURNAL_FSYNC:{e}"))?;
    sync_dir(dir)?;
    write_highwater(dir,0)
}
fn advance(dir:&Path,nonce:[u8;32],crash:bool)->Result<(),String>{
    let current=inspect(dir)?;
    let records=read_journal(dir)?;
    if records.iter().any(|r|r.nonce==nonce){return Err("NONCE_REPLAY".into());}
    if records.len()>=MAX_ROWS{return Err("ROW_CAPACITY_HOLD".into());}
    let next=current.checked_add(1).ok_or("COUNTER_OVERFLOW")?;
    let mut f=OpenOptions::new().append(true).open(dir.join("journal.bin"))
      .map_err(|e|e.to_string())?;
    f.write_all(&encode(&Record{counter:next,parent:current,nonce}))
        .map_err(|e|e.to_string())?;
    f.sync_all().map_err(|e|format!("JOURNAL_FSYNC:{e}"))?;
    if crash {std::process::abort();}
    write_highwater(dir,next)?;
    Ok(())
}
fn operate(args:&[String])->Result<String,String>{
    if args.len()<3{return Err("USAGE: <init|advance|inspect|abort-after-journal> <directory> [nonce64]".into());}
    let dir=PathBuf::from(&args[2]);
    match args[1].as_str(){
      "init"|"advance"|"abort-after-journal"=>{
        if args.len()!=4{return Err("NONCE_ARGUMENT_REQUIRED".into());}
        let nonce=parse_hex(&args[3])?;
        match args[1].as_str(){
          "init"=>{init(&dir,nonce)?;Ok("INIT_COUNTER_0_HOLD".into())}
          "advance"=>{advance(&dir,nonce,false)?;Ok("ADVANCE_DURABLE_HOLD".into())}
          _=>{advance(&dir,nonce,true)?;Err("ABORT_NOT_REACHED".into())}
        }
      },
      "inspect"=>{let n=inspect(&dir)?;Ok(format!("SOURCE_OWNED_COUNTER_{n}_HOLD"))},
      _=>Err("UNKNOWN_COMMAND".into()),
    }
}
fn main(){
    let args:Vec<String>=env::args().collect();
    match operate(&args){
        Ok(s)=>println!("{s}"),
        Err(e)=>{eprintln!("HOLD:{e}");std::process::exit(2);}
    }
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test] fn crc_roundtrip(){let r=Record{counter:5,parent:4,nonce:[7;32]};assert_eq!(decode(&encode(&r)).unwrap(),r);}
 #[test] fn damaged_record(){let mut b=encode(&Record{counter:1,parent:0,nonce:[0;32]});b[25]^=1;assert_eq!(decode(&b).unwrap_err(),"CRC_MISMATCH");}
 #[test] fn truncated_record(){assert_eq!(decode(&[0;20]).unwrap_err(),"TRUNCATED_RECORD");}
 #[test] fn wrong_magic(){let mut b=encode(&Record{counter:0,parent:0,nonce:[0;32]});b[0]=1;assert_eq!(decode(&b).unwrap_err(),"MAGIC_INVALID");}
 #[test] fn parse_nonce(){assert_eq!(parse_hex(&"a".repeat(64)).unwrap(),[0xaa;32]);}
 #[test] fn reject_short_nonce(){assert!(parse_hex("dead").is_err());}
 #[test] fn reject_bad_hex(){assert!(parse_hex(&"z".repeat(64)).is_err());}
 #[test] fn crc_changed_bytes(){assert_ne!(crc32(b"one"),crc32(b"two"));}
}
