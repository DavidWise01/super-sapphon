//! SAPPHON-290: read-only detached source-owned highwater observations.
//! Any source-owned anchor can be rewritten by its custodian. This phase
//! proves neither outside custody nor authenticated trust.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn witness(s:&str)->bool{!s.is_empty()&&s.len()<=40&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA256_UNAVAILABLE")?;
 p.stdin.take().ok_or("HASH_STDIN")?.write_all(bytes).map_err(|_|"HASH_WRITE")?;
 let o=p.wait_with_output().map_err(|_|"HASH_WAIT")?;
 if !o.status.success(){return Err("HASH_PROCESS_FAILED".into());}
 let s=String::from_utf8(o.stdout).map_err(|_|"HASH_OUTPUT_UTF8")?;
 let d=s.split_whitespace().next().ok_or("HASH_EMPTY")?;
 if !hex64(d){return Err("HASH_FORMAT".into());}Ok(d.into())
}
fn read(path:&Path,limit:u64)->Result<String,String>{
 let meta=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !meta.is_file()||meta.file_type().is_symlink()||meta.len()>limit{return Err("FILE_TYPE_SIZE_HOLD".into());}
 let mut b=String::new();
 File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(limit+1).read_to_string(&mut b).map_err(|_|"FILE_UTF8_HOLD")?;
 if b.len() as u64>limit||!b.ends_with('\n'){return Err("TRUNCATED_FILE_HOLD".into());}
 Ok(b)
}
fn field<'a>(line:&'a str,name:&str)->Option<&'a str>{
 let marker=format!("{name}=");
 line.split('|').filter_map(|p|p.strip_prefix(&marker)).next()
}
#[derive(Clone,Debug)]
struct Anchor{who:String,rows:usize,nonce:String,head:String,digest:String}
fn audit(reg:&Path,who:&str,key:&Path,b289:&Path)->Result<Anchor,String>{
 if !witness(who){return Err("INVALID_WITNESS_HOLD".into());}
 let out=Command::new(b289).arg("audit").arg(reg).arg(who).arg(key).output().map_err(|_|"RUST289_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("RUST289_AUDIT_REJECTED_HOLD".into());}
 let s=String::from_utf8(out.stdout).map_err(|_|"AUDIT_UTF8_HOLD")?;
 if s.lines().count()!=1||s.len()>2048||!s.starts_with("SAPPHON289|1|audit=VALID_SOURCE_OWNED|")||!s.contains("|independent_enrollment=UNVERIFIED|")||!s.contains("|recovery_authorized=false|decision=HOLD|"){return Err("AUDIT_SCHEMA_HOLD".into());}
 let rows=field(&s,"rows").ok_or("ROWS_MISSING_HOLD")?.parse::<usize>().map_err(|_|"ROWS_INVALID_HOLD")?;
 let nonce=field(&s,"highwater").ok_or("NONCE_MISSING_HOLD")?.to_string();
 let head=field(&s,"head").ok_or("HEAD_MISSING_HOLD")?.to_string();
 if rows==0||rows>128||!hex64(&nonce)||!hex64(&head){return Err("AUDIT_FIELDS_HOLD".into());}
 Ok(Anchor{who:who.into(),rows,nonce,head,digest:String::new()})
}
fn body(a:&Anchor)->String{
 format!("SAPPHON290|1|witness={}|rows={}|highwater={}|head={}|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|decision=HOLD|watermark=.dlw\n",a.who,a.rows,a.nonce,a.head)
}
fn capture(a:&Anchor)->Result<String,String>{
 let s=body(a);
 Ok(format!("{s}ANCHOR_SHA256|{}\n",sha(s.as_bytes())?))
}
fn parse(s:&str)->Result<Anchor,String>{
 if s.len()>2048||!s.ends_with('\n')||s.lines().count()!=2{return Err("ANCHOR_SCHEMA_HOLD".into());}
 let mut lines=s.lines();let first=lines.next().unwrap();let second=lines.next().unwrap();
 if !first.starts_with("SAPPHON290|1|")||!first.ends_with("|custody=SOURCE_OWNED|independent_authentication=UNVERIFIED|decision=HOLD|watermark=.dlw"){return Err("ANCHOR_SECURITY_FIELDS_HOLD".into());}
 let who=field(first,"witness").ok_or("ANCHOR_WITNESS_MISSING")?;
 let rows=field(first,"rows").ok_or("ANCHOR_ROWS_MISSING")?.parse::<usize>().map_err(|_|"ANCHOR_ROWS_INVALID")?;
 let nonce=field(first,"highwater").ok_or("ANCHOR_NONCE_MISSING")?;
 let head=field(first,"head").ok_or("ANCHOR_HEAD_MISSING")?;
 if !witness(who)||rows==0||rows>128||!hex64(nonce)||!hex64(head){return Err("ANCHOR_FIELDS_HOLD".into());}
 let a=Anchor{who:who.into(),rows,nonce:nonce.into(),head:head.into(),digest:String::new()};
 if body(&a).trim_end_matches('\n')!=first{return Err("ANCHOR_NONCANONICAL_HOLD".into());}
 let digest=second.strip_prefix("ANCHOR_SHA256|").ok_or("ANCHOR_DIGEST_MISSING")?;
 if !hex64(digest)||sha(body(&a).as_bytes())?!=digest{return Err("ANCHOR_DIGEST_MISMATCH_HOLD".into());}
 Ok(Anchor{digest:digest.into(),..a})
}
fn detached(path:&Path)->Result<Anchor,String>{parse(&read(path,2048)?)}
fn inspect(anchor:&Anchor,current:&Anchor)->&'static str{
 if anchor.who!=current.who{return "WITNESS_SUBSTITUTION_HOLD";}
 if current.rows<anchor.rows{return "REGISTRY_ROLLBACK_HOLD";}
 if current.rows==anchor.rows {
  if current.head==anchor.head&&current.nonce==anchor.nonce{return "EXACT_SOURCE_OWNED_HOLD";}
  return "SAME_HEIGHT_CONTRADICTION_HOLD";
 }
 // A higher row count alone is not proof of ancestry: inspect retained history.
 "HIGHER_REGISTRY_REQUIRES_ANCESTRY_HOLD"
}
fn ancestry(reg:&Path,a:&Anchor,current:&Anchor)->Result<&'static str,String>{
 if current.rows<=a.rows{return Ok(inspect(a,current));}
 let s=read(&reg.join("nonce-ledger.log"),65536)?;
 let lines:Vec<_>=s.lines().collect();
 if lines.len()!=current.rows{return Err("REGISTRY_ROW_COUNT_CHANGED_HOLD".into());}
 let line=lines.get(a.rows-1).ok_or("ANCHOR_PREFIX_MISSING_HOLD")?;
 let f:Vec<_>=line.split('|').collect();
 if f.len()!=9{return Err("REGISTRY_ROW_SCHEMA_HOLD".into());}
 if f[8]!=a.head||f[5]!=a.nonce{return Ok("DIVERGENT_ANCESTRY_HOLD");}
 Ok("DESCENDANT_SOURCE_OWNED_HOLD")
}
fn operate(args:&[String])->Result<String,String>{
 match (args.get(1).map(String::as_str),args.len()){
  (Some("capture"),7)=>{
   if args[6]!="stdout"{return Err("CAPTURE_STDOUT_ONLY_HOLD".into());}
   let a=audit(Path::new(&args[2]),&args[3],Path::new(&args[4]),Path::new(&args[5]))?;
   Ok(capture(&a)?.trim_end_matches('\n').into())
  },
  (Some("inspect"),7)=>{
   let a=detached(Path::new(&args[2]))?;
   let current=audit(Path::new(&args[3]),&args[4],Path::new(&args[5]),Path::new(&args[6]))?;
   let classification=if current.rows>a.rows&&current.who==a.who{ancestry(Path::new(&args[3]),&a,&current)?}else{inspect(&a,&current)};
   Ok(format!("SAPPHON290|1|result={classification}|anchor_sha256={}|anchor_head={}|current_head={}|anchor_rows={}|current_rows={}|independent_custody=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",a.digest,a.head,current.head,a.rows,current.rows))
  },
  (Some("compare"),4)=>{
   let a=detached(Path::new(&args[2]))?;let b=detached(Path::new(&args[3]))?;
   let status=if a.who!=b.who{"WITNESS_MISMATCH_HOLD"}
    else if a.rows==b.rows&&a.head==b.head&&a.nonce==b.nonce{"SOURCE_OWNED_AGREEMENT_HOLD"}
    else if a.rows==b.rows{"CONTRADICTORY_SAME_HEIGHT_HOLD"}
    else{"DIFFERENT_HEIGHT_UNRESOLVED_HOLD"};
   Ok(format!("SAPPHON290|1|comparison={status}|anchor_a_sha256={}|anchor_b_sha256={}|both_retained=true|independent_custody=UNVERIFIED|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",a.digest,b.digest))
  },
  _=>Err("USAGE capture <registry> <witness> <pubkey> <rust289> stdout | inspect <detached_anchor> <registry> <witness> <pubkey> <rust289> | compare <anchor_a> <anchor_b>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match operate(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]
mod tests{
 use super::*;
 fn a(rows:usize,head:&str)->Anchor{Anchor{who:"witnessA".into(),rows,nonce:format!("{rows:064x}"),head:head.into(),digest:String::new()}}
 #[test]fn roundtrip(){let x=a(2,&"a".repeat(64));let s=capture(&x).unwrap();let y=parse(&s).unwrap();assert_eq!(y.head,x.head);}
 #[test]fn self_hash_tamper(){let x=a(2,&"a".repeat(64));let s=capture(&x).unwrap().replace("rows=2","rows=3");assert!(parse(&s).is_err());}
 #[test]fn rollback(){assert_eq!(inspect(&a(3,&"a".repeat(64)),&a(1,&"b".repeat(64))),"REGISTRY_ROLLBACK_HOLD");}
 #[test]fn same_height_contradiction(){assert_eq!(inspect(&a(2,&"a".repeat(64)),&a(2,&"b".repeat(64))),"SAME_HEIGHT_CONTRADICTION_HOLD");}
}
