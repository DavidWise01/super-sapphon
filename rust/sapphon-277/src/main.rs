//! SAPPHON-277 native immutable checkpoint receipt acquisition.
//! This is a source-owned readout, NOT external custody or signature proof.
use std::{env,fs::{self,File,OpenOptions},io::Write,path::{Path,PathBuf},process::Command};
const SCHEMA:&str="SAPPHON277";
#[derive(Clone,Debug,PartialEq,Eq)]
struct Receipt{counter:u64,generation:u64,head_sha256:String}
fn check_hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn parse(s:&str)->Result<Receipt,String>{
 if !s.ends_with('\n'){return Err("TRUNCATED_RECEIPT".into());}
 let fields:Vec<_>=s.trim_end_matches('\n').split('|').collect();
 if fields.len()!=5||fields[0]!=SCHEMA||fields[1]!="1"{return Err("RECEIPT_SCHEMA_INVALID".into());}
 let counter=fields[2].parse::<u64>().map_err(|_|"RECEIPT_COUNTER_INVALID")?;
 let generation=fields[3].parse::<u64>().map_err(|_|"RECEIPT_GENERATION_INVALID")?;
 if !check_hex(fields[4]){return Err("RECEIPT_SHA256_INVALID".into());}
 Ok(Receipt{counter,generation,head_sha256:fields[4].into()})
}
fn format(r:&Receipt)->String{
 format!("{SCHEMA}|1|{}|{}|{}\n",r.counter,r.generation,r.head_sha256)
}
fn run_child(binary:&Path,command:&str,dir:&Path,other:Option<&Path>)->Result<String,String>{
 let mut c=Command::new(binary);c.arg(command).arg(dir);
 if let Some(b)=other{c.arg(b);}
 let output=c.output().map_err(|e|format!("CHILD_PROCESS_SPAWN:{e}"))?;
 if !output.status.success(){return Err(format!("CHILD_PROCESS_HOLD:{}",String::from_utf8_lossy(&output.stderr).trim()));}
 Ok(String::from_utf8_lossy(&output.stdout).trim().into())
}
fn source(dir:&Path,bin276:&Path,bin275:&Path)->Result<Receipt,String>{
 let status=run_child(bin276,"inspect",dir,Some(bin275))?;
 if !status.starts_with("CHECKPOINT_")||!status.ends_with("_VERIFIED_SOURCE_OWNED_HOLD"){
   return Err("NATIVE_CHECKPOINT_NOT_VERIFIED".into());
 }
 let high=fs::read_to_string(dir.join("highwater")).map_err(|_|"HIGHWATER_MISSING")?;
 if !high.ends_with('\n'){return Err("HIGHWATER_MALFORMED".into());}
 let counter=high.trim().parse::<u64>().map_err(|_|"HIGHWATER_MALFORMED")?;
 let raw=fs::read_to_string(dir.join("checkpoints/checkpoint-head")).map_err(|_|"CHECKPOINT_HEAD_MISSING")?;
 if !raw.ends_with('\n'){return Err("TRUNCATED_CHECKPOINT_HEAD".into());}
 let pieces:Vec<_>=raw.trim_end_matches('\n').split('|').collect();
 if pieces.len()!=2{return Err("CHECKPOINT_HEAD_SCHEMA_INVALID".into());}
 let generation=pieces[0].parse::<u64>().map_err(|_|"HEAD_GENERATION_INVALID")?;
 if !check_hex(pieces[1]){return Err("HEAD_SHA256_INVALID".into());}
 let expected=format!("CHECKPOINT_{generation}_VERIFIED_SOURCE_OWNED_HOLD");
 if status!=expected{return Err("CHILD_CHECKPOINT_GENERATION_MISMATCH".into());}
 Ok(Receipt{counter,generation,head_sha256:pieces[1].into()})
}
fn sync_dir(dir:&Path)->Result<(),String>{
 File::open(dir).and_then(|f|f.sync_all()).map_err(|e|format!("DIRECTORY_FSYNC:{e}"))
}
fn export(dir:&Path,b276:&Path,b275:&Path,target:&Path)->Result<String,String>{
 let receipt=source(dir,b276,b275)?;
 if target.exists(){return Err("IMMUTABLE_RECEIPT_ALREADY_EXISTS".into());}
 let parent=target.parent().ok_or("RECEIPT_PARENT_MISSING")?;
 fs::create_dir_all(parent).map_err(|e|format!("CREATE_RECEIPT_DIR:{e}"))?;
 let mut f=OpenOptions::new().write(true).create_new(true).open(target)
    .map_err(|e|format!("CREATE_NEW_RECEIPT:{e}"))?;
 f.write_all(format(&receipt).as_bytes()).and_then(|_|f.sync_all())
    .map_err(|e|format!("RECEIPT_FSYNC:{e}"))?;
 sync_dir(parent)?;
 Ok("SOURCE_OWNED_IMMUTABLE_RECEIPT_EXPORTED_HOLD".into())
}
fn compare(dir:&Path,b276:&Path,b275:&Path,file:&Path)->Result<String,String>{
 let expected=source(dir,b276,b275)?;
 let receipt=parse(&fs::read_to_string(file).map_err(|_|"RECEIPT_NOT_PRESENT")?)?;
 if receipt.counter!=expected.counter{return Err("RECEIPT_COUNTER_CONFLICT".into());}
 if receipt.generation!=expected.generation{return Err("RECEIPT_GENERATION_CONFLICT".into());}
 if receipt.head_sha256!=expected.head_sha256{return Err("RECEIPT_CHECKPOINT_SHA256_CONFLICT".into());}
 Ok("SOURCE_OWNED_RECEIPT_MATCH_NOT_INDEPENDENT_HOLD".into())
}
fn inspect(file:&Path)->Result<String,String>{
 let p=parse(&fs::read_to_string(file).map_err(|_|"RECEIPT_NOT_PRESENT")?)?;
 Ok(format!("RECEIPT_PARSE_VALID_GENERATION_{}_NO_EXTERNAL_CUSTODY_HOLD",p.generation))
}
fn operate(a:&[String])->Result<String,String>{
 if a.len()<3{return Err("USAGE: <export|compare|inspect> <state-or-receipt> [binary276 binary275 receipt]".into());}
 if a[1]=="inspect"{
   if a.len()!=3{return Err("INSPECT_REQUIRES_RECEIPT".into());}
   return inspect(Path::new(&a[2]))
 }
 if a.len()!=6{return Err("EXPORT_COMPARE_REQUIRE_NATIVE_BINARIES_AND_RECEIPT".into());}
 let (dir,b276,b275,target)=(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),Path::new(&a[5]));
 match a[1].as_str(){
 "export"=>export(dir,b276,b275,target),
 "compare"=>compare(dir,b276,b275,target),
 _=>Err("UNKNOWN_COMMAND".into())
 }
}
fn main(){
 let args:Vec<String>=env::args().collect();
 match operate(&args){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");std::process::exit(2);}}
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn receipt_round_trip(){let r=Receipt{counter:9,generation:3,head_sha256:"a".repeat(64)};assert_eq!(parse(&format(&r)).unwrap(),r);}
 #[test]fn reject_truncation(){assert_eq!(parse("SAPPHON277|1|0|0|").unwrap_err(),"TRUNCATED_RECEIPT");}
 #[test]fn reject_unknown_schema(){assert_eq!(parse("WRONG|1|0|0|".to_string().as_str()).unwrap_err(),"TRUNCATED_RECEIPT");}
 #[test]fn reject_wrong_version(){assert_eq!(parse(&format!("SAPPHON277|2|0|0|{}\n","a".repeat(64))).unwrap_err(),"RECEIPT_SCHEMA_INVALID");}
 #[test]fn reject_bad_digest(){assert_eq!(parse("SAPPHON277|1|0|0|oops\n").unwrap_err(),"RECEIPT_SHA256_INVALID");}
 #[test]fn reject_missing_counter(){assert_eq!(parse(&format!("SAPPHON277|1|nope|0|{}\n","a".repeat(64))).unwrap_err(),"RECEIPT_COUNTER_INVALID");}
 #[test]fn rejects_uppercase_hash(){assert!(!check_hex(&"A".repeat(64)));}
 #[test]fn no_independent_admission_operation(){let args=vec!["bin".into(),"grant-custody".into(),"x".into()];assert_eq!(operate(&args).unwrap_err(),"EXPORT_COMPARE_REQUIRE_NATIVE_BINARIES_AND_RECEIPT");}
}
