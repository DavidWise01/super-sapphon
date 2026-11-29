//! SAPPHON-278 detached local Rust forensic receipt inspection.
//! Detached process is still owner controlled: no external custodial authority.
use std::{env,fs::{self,File,OpenOptions},io::Write,path::Path,process::Command};
#[derive(Debug,PartialEq,Eq)]
struct Receipt {counter:u64,generation:u64,head:String}
fn lowercase_hex64(s:&str)->bool{
    s.len()==64 && s.bytes().all(|x|x.is_ascii_hexdigit()&&!x.is_ascii_uppercase())
}
fn parse(src:&[u8])->Result<Receipt,&'static str>{
    if src.len()>256{return Err("RECEIPT_SIZE_BOUND");}
    let text=std::str::from_utf8(src).map_err(|_|"RECEIPT_NOT_UTF8")?;
    if !text.ends_with('\n'){return Err("RECEIPT_TRUNCATED");}
    let fields:Vec<_>=text.trim_end_matches('\n').split('|').collect();
    if fields.len()!=5||fields[0]!="SAPPHON277"||fields[1]!="1"{return Err("RECEIPT_SCHEMA_INVALID");}
    let counter=fields[2].parse::<u64>().map_err(|_|"COUNTER_INVALID")?;
    let generation=fields[3].parse::<u64>().map_err(|_|"GENERATION_INVALID")?;
    if !lowercase_hex64(fields[4]){return Err("HEAD_DIGEST_INVALID");}
    Ok(Receipt{counter,generation,head:fields[4].into()})
}
fn hash_file(file:&Path)->Result<String,String>{
    // Uses the Linux coreutils sha256sum binary, not an independently authenticated provider.
    let out=Command::new("sha256sum").arg("--").arg(file).output()
        .map_err(|e|format!("SHA256SUM_UNAVAILABLE:{e}"))?;
    if !out.status.success(){return Err("SHA256SUM_FAILED".into());}
    let output=String::from_utf8(out.stdout).map_err(|_|"SHA256SUM_NON_UTF8")?;
    let hash=output.split_whitespace().next().ok_or("SHA256SUM_EMPTY")?;
    if !lowercase_hex64(hash){return Err("SHA256SUM_MALFORMED".into());}
    Ok(hash.to_string())
}
fn verified(file:&Path,pin:&str)->Result<Receipt,String>{
    if !lowercase_hex64(pin){return Err("PIN_SHA256_INVALID".into());}
    let bytes=fs::read(file).map_err(|_|"DETACHED_RECEIPT_MISSING")?;
    let receipt=parse(&bytes).map_err(|e|e.to_string())?;
    if hash_file(file)?!=pin{return Err("DETACHED_RECEIPT_SHA256_MISMATCH".into());}
    Ok(receipt)
}
fn archive(input:&Path,pin:&str,destination:&Path)->Result<String,String>{
    let _=verified(input,pin)?;
    if destination.exists(){return Err("DETACHED_ARCHIVE_ALREADY_EXISTS".into());}
    let parent=destination.parent().ok_or("ARCHIVE_PARENT_MISSING")?;
    fs::create_dir_all(parent).map_err(|e|e.to_string())?;
    let bytes=fs::read(input).map_err(|_|"DETACHED_SOURCE_MISSING")?;
    let mut file=OpenOptions::new().create_new(true).write(true).open(destination)
       .map_err(|e|format!("ARCHIVE_CREATE_NEW:{e}"))?;
    file.write_all(&bytes).and_then(|_|file.sync_all())
       .map_err(|e|format!("ARCHIVE_FSYNC:{e}"))?;
    File::open(parent).and_then(|f|f.sync_all()).map_err(|e|format!("ARCHIVE_DIR_FSYNC:{e}"))?;
    Ok("DETACHED_SOURCE_OWNED_RECEIPT_ARCHIVED_HOLD".into())
}
fn compare(a:&Path,ap:&str,b:&Path,bp:&str)->Result<String,String>{
    let ra=verified(a,ap)?;
    let rb=verified(b,bp)?;
    if ra.counter!=rb.counter{return Err("CONFLICTING_HIGHWATER_CLAIMS".into());}
    if ra.generation!=rb.generation{return Err("CONFLICTING_GENERATION_CLAIMS".into());}
    if ra.head!=rb.head{return Err("CONFLICTING_CHECKPOINT_HEADS".into());}
    Ok("MATCHING_SOURCE_OWNED_RECEIPTS_NO_CUSTODY_AUTHORITY_HOLD".into())
}
fn operate(args:&[String])->Result<String,String>{
    match args.get(1).map(|s|s.as_str()){
        Some("verify") if args.len()==4=>{
            let r=verified(Path::new(&args[2]),&args[3])?;
            Ok(format!("DETACHED_RECEIPT_GENERATION_{}_SOURCE_OWNED_HOLD",r.generation))
        },
        Some("archive") if args.len()==5=>archive(Path::new(&args[2]),&args[3],Path::new(&args[4])),
        Some("compare") if args.len()==6=>compare(Path::new(&args[2]),&args[3],Path::new(&args[4]),&args[5]),
        Some("verify")|Some("archive")|Some("compare")=>Err("ARGUMENT_COUNT_INVALID".into()),
        _=>Err("UNKNOWN_COMMAND".into()),
    }
}
fn main(){
    let args:Vec<String>=env::args().collect();
    match operate(&args){Ok(msg)=>println!("{msg}"),Err(e)=>{eprintln!("HOLD:{e}");std::process::exit(2);}}
}
#[cfg(test)]
mod tests{
use super::*;
fn good()->Vec<u8>{format!("SAPPHON277|1|2|2|{}\n","a".repeat(64)).into_bytes()}
#[test]fn parse_valid(){assert_eq!(parse(&good()).unwrap().generation,2);}
#[test]fn detect_missing_newline(){let mut b=good();b.pop();assert_eq!(parse(&b),Err("RECEIPT_TRUNCATED"));}
#[test]fn detect_bad_head(){let mut b=good();b[20]=b'Z';assert_eq!(parse(&b),Err("HEAD_DIGEST_INVALID"));}
#[test]fn detect_invalid_version(){let mut b=good();b[10]=b'2';assert_eq!(parse(&b),Err("RECEIPT_SCHEMA_INVALID"));}
#[test]fn checksum_pin_format(){assert!(!lowercase_hex64("z"));}
#[test]fn lowercase_hash_only(){assert!(!lowercase_hex64(&"A".repeat(64)));}
#[test]fn reject_unknown_command(){assert_eq!(operate(&["bin".into(),"grant".into()]).unwrap_err(),"UNKNOWN_COMMAND");}
#[test]fn reject_missing_arguments(){assert_eq!(operate(&["bin".into(),"verify".into()]).unwrap_err(),"ARGUMENT_COUNT_INVALID");}
}
