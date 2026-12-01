//! SAPPHON-360 — persistent two-witness checkpoint history and fixed outside highwater.
//! Source-owned local custody; signing-key count does NOT establish independent witnesses.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_INPUT_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(h){return Err("SHA_FORMAT_HOLD".into())}Ok(h.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut b=Vec::new();File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("FILE_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(l:&'a str,k:&str)->Option<&'a str>{l.split('|').find_map(|x|x.strip_prefix(&format!("{k}=")))}
fn num(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"NUMBER_INVALID_HOLD")?;if n.to_string()!=s{return Err("NUMBER_NONCANONICAL_HOLD".into())}Ok(n)}
struct Context{freeze:String,genesis:String,a:String,b:String}
fn context(a:&[String])->Result<Context,String>{
 let c=Context{freeze:a[3].clone(),genesis:a[4].clone(),a:a[5].clone(),b:a[6].clone()};
 if ![&c.freeze,&c.genesis,&c.a,&c.b].iter().all(|v|hex(v))||c.a==c.b{return Err("CONTEXT_INVALID_HOLD".into())}Ok(c)
}
fn header(c:&Context)->String{
 format!("SAPPHON360LOG|1|freeze_sha256={}|genesis_root={}|witness_a={}|witness_b={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n",c.freeze,c.genesis,c.a,c.b)
}
struct Receipt{challenge:String,rotations:u64,anchor:String}
fn receipt(raw:&[u8],witness:&str,c:&Context)->Result<Receipt,String>{
 let text=std::str::from_utf8(raw).map_err(|_|"RECEIPT_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=1{return Err("RECEIPT_LINES_HOLD".into())}
 let l=text.trim_end_matches('\n');
 let challenge=field(l,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.to_string();
 let rotations=num(field(l,"rotations").ok_or("ROTATIONS_MISSING_HOLD")?)?;
 let anchor=field(l,"anchor_sha256").ok_or("ANCHOR_MISSING_HOLD")?.to_string();
 if !hex(&challenge)||!hex(&anchor){return Err("RECEIPT_FIELDS_HOLD".into())}
 let expected=format!("SAPPHON359WITNESS|1|witness={witness}|challenge={challenge}|rotations={rotations}|anchor_sha256={anchor}|genesis_root={}|freeze_sha256={}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",c.genesis,c.freeze);
 if text!=expected{return Err("RECEIPT_SCHEMA_HOLD".into())}
 Ok(Receipt{challenge,rotations,anchor})
}
fn entry(seq:u64,r:&Receipt,receipt_a:&str,receipt_b:&str,previous:&str)->Result<String,String>{
 let body=format!("SAPPHON360|1|sequence={seq}|rotations={}|challenge={}|anchor_sha256={}|receipt_a_sha256={receipt_a}|receipt_b_sha256={receipt_b}|previous={previous}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",r.rotations,r.challenge,r.anchor);
 Ok(format!("{body}|sha256={}\n",sha(body.as_bytes())?))
}
struct History{c:Context,heads:Vec<String>,rotations:Vec<Option<u64>>,seen_challenges:HashSet<String>,seen_receipts:HashSet<String>}
fn parse(raw:&[u8])->Result<History,String>{
 let text=std::str::from_utf8(raw).map_err(|_|"LOG_UTF8_HOLD")?;
 if !text.ends_with('\n'){return Err("LOG_TRUNCATED_HOLD".into())}
 let mut lines=text.lines();let first=lines.next().ok_or("LOG_EMPTY_HOLD")?;
 let c=Context{freeze:field(first,"freeze_sha256").ok_or("FREEZE_HOLD")?.to_string(),
 genesis:field(first,"genesis_root").ok_or("GENESIS_HOLD")?.to_string(),
 a:field(first,"witness_a").ok_or("WITNESS_A_HOLD")?.to_string(),
 b:field(first,"witness_b").ok_or("WITNESS_B_HOLD")?.to_string()};
 if ![&c.freeze,&c.genesis,&c.a,&c.b].iter().all(|v|hex(v))||c.a==c.b||
 first!=header(&c).trim_end(){return Err("LOG_GENESIS_HOLD".into())}
 let mut previous=sha(header(&c).as_bytes())?;
 let mut heads=vec![previous.clone()];let mut rotations=vec![None];
 let mut seen_challenges=HashSet::new();let mut seen_receipts=HashSet::new();
 let mut last=None;
 for (i,line) in lines.enumerate(){
  let seq=u64::try_from(i).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let r=Receipt{rotations:num(field(line,"rotations").ok_or("ROTATIONS_MISSING_HOLD")?)?,
  challenge:field(line,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.to_string(),
  anchor:field(line,"anchor_sha256").ok_or("ANCHOR_MISSING_HOLD")?.to_string()};
  let a=field(line,"receipt_a_sha256").ok_or("RECEIPT_A_HOLD")?;
  let b=field(line,"receipt_b_sha256").ok_or("RECEIPT_B_HOLD")?;
  if ![&r.challenge,&r.anchor,&a.to_string(),&b.to_string()].iter().all(|s|hex(s))||
   a==b||!seen_challenges.insert(r.challenge.clone())||
   !seen_receipts.insert(a.to_string())||!seen_receipts.insert(b.to_string())||
   last.is_some_and(|v|r.rotations<=v){return Err("REPLAY_EQUIVOCATION_OR_STALE_HOLD".into())}
  if format!("{line}\n")!=entry(seq,&r,a,b,&previous)?{return Err("LOG_CHAIN_HOLD".into())}
  previous=field(line,"sha256").ok_or("ENTRY_HASH_HOLD")?.to_string();
  heads.push(previous.clone());rotations.push(Some(r.rotations));last=Some(r.rotations);
 }
 Ok(History{c,heads,rotations,seen_challenges,seen_receipts})
}
fn checkpoint(h:&History,n:usize)->Result<String,String>{
 let head=h.heads.get(n).ok_or("PIN_OUTSIDE_HISTORY_HOLD")?;
 let rotations=h.rotations.get(n).ok_or("PIN_ROTATIONS_HOLD")?.map_or("NONE".to_string(),|v|v.to_string());
 let body=format!("SAPPHON360ANCHOR|1|sessions={n}|rotations={rotations}|head={head}|freeze_sha256={}|genesis_root={}|witness_a={}|witness_b={}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",h.c.freeze,h.c.genesis,h.c.a,h.c.b);
 Ok(format!("{body}ANCHOR_SHA256|{}\n",sha(body.as_bytes())?))
}
struct Lock(PathBuf);
impl Drop for Lock{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn lock(p:&Path)->Result<Lock,String>{
 let path=PathBuf::from(format!("{}.lock",p.display()));
 let mut f=OpenOptions::new().create_new(true).write(true).open(&path).map_err(|_|"LOG_LOCKED_HOLD")?;
 f.write_all(b"SAPPHON360_LOCK\n").map_err(|_|"LOCK_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"LOCK_SYNC_HOLD")?;Ok(Lock(path))
}
fn init(a:&[String])->Result<String,String>{
 let c=context(a)?;let path=Path::new(&a[2]);let _lock=lock(path)?;
 let mut f=OpenOptions::new().create_new(true).write(true).open(path).map_err(|_|"LOG_EXISTS_HOLD")?;
 f.write_all(header(&c).as_bytes()).map_err(|_|"INIT_WRITE_HOLD")?;f.sync_all().map_err(|_|"INIT_SYNC_HOLD")?;
 Ok("SAPPHON360|1|registry=INITIALIZED|sessions=0|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw".into())
}
fn check_context(h:&History,c:&Context)->Result<(),String>{
 if h.c.freeze!=c.freeze||h.c.genesis!=c.genesis||h.c.a!=c.a||h.c.b!=c.b{return Err("ENROLLED_CONTEXT_CHANGED_HOLD".into())}Ok(())
}
fn audit(a:&[String])->Result<String,String>{
 let c=context(a)?;let _lock=lock(Path::new(&a[2]))?;
 let h=parse(&read(Path::new(&a[2]),CAP)?)?;check_context(&h,&c)?;
 Ok(format!("SAPPHON360|1|audit=LOCAL_ENROLLED_CHECKPOINT_HISTORY_VALID|sessions={}|head={}|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",h.heads.len()-1,h.heads.last().unwrap()))
}
fn capture(p:&Path)->Result<String,String>{
 let _lock=lock(p)?;let h=parse(&read(p,CAP)?)?;let receipt=checkpoint(&h,h.heads.len()-1)?;
 Ok(format!("{receipt}OUTSIDE_SHA256|{}",sha(receipt.as_bytes())?))
}
fn compare(p:&Path,receipt:&Path,pin:&str,expected_a:&str,expected_b:&str)->Result<String,String>{
 if ![pin,expected_a,expected_b].iter().all(|v|hex(v)){return Err("PIN_FORMAT_HOLD".into())}
 let _lock=lock(p)?;let anchor=read(receipt,2048)?;
 if sha(&anchor)?!=pin{return Err("EXTERNAL_PIN_MISMATCH_HOLD".into())}
 let t=std::str::from_utf8(&anchor).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if t.lines().count()!=2||!t.ends_with('\n'){return Err("ANCHOR_LINES_HOLD".into())}
 let first=t.lines().next().ok_or("ANCHOR_EMPTY_HOLD")?;
 let n=usize::try_from(num(field(first,"sessions").ok_or("ANCHOR_SESSION_HOLD")?)?).map_err(|_|"ANCHOR_SESSION_OVERFLOW_HOLD")?;
 let original=read(p,CAP)?;let h=parse(&original)?;
 if h.c.a!=expected_a||h.c.b!=expected_b{return Err("WITNESS_ENROLLMENT_REPLACED_HOLD".into())}
 if anchor!=checkpoint(&h,n)?.as_bytes(){return Err("HISTORICAL_ROLLBACK_OR_FORK_HOLD".into())}
 if anchor!=read(receipt,2048)?||original!=read(p,CAP)?{return Err("CHECKPOINT_RACE_HOLD".into())}
 Ok(format!("SAPPHON360|1|comparison=FIXED_PIN_WITNESS_HISTORY_HOLD|pinned_sessions={n}|current_sessions={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",h.heads.len()-1))
}
fn append(a:&[String])->Result<String,String>{
 // append <log> <freeze> <genesis> <witness_a> <witness_b> <rust359>
 // <registry358> <anchor358> <outside_pin358> <challenge64>
 // <receiptA> <sigA> <pubA> <receiptB> <sigB> <pubB> <rust358>
 if a.len()!=19{return Err("APPEND_ARGUMENTS_HOLD".into())}
 let c=context(a)?;let p=Path::new(&a[2]);let _lock=lock(p)?;
 let original=read(p,CAP)?;let h=parse(&original)?;check_context(&h,&c)?;
 let ra_bytes=read(Path::new(&a[12]),2048)?;
 let rb_bytes=read(Path::new(&a[15]),2048)?;
 let ra=receipt(&ra_bytes,&c.a,&c)?;let rb=receipt(&rb_bytes,&c.b,&c)?;
 if ra.challenge!=a[11]||ra.challenge!=rb.challenge||ra.rotations!=rb.rotations||ra.anchor!=rb.anchor||
  h.seen_challenges.contains(&ra.challenge)||h.rotations.last().copied().flatten().is_some_and(|v|ra.rotations<=v){
  return Err("CROSS_SESSION_REPLAY_OR_CONFLICT_HOLD".into())}
 let digest_a=sha(&ra_bytes)?;let digest_b=sha(&rb_bytes)?;
 if h.seen_receipts.contains(&digest_a)||h.seen_receipts.contains(&digest_b)||digest_a==digest_b{
  return Err("DUPLICATE_RECEIPT_HOLD".into())}
 let out=Command::new(&a[7]).arg("verify").args([
 &a[8],&a[9],&a[10],&a[4],&a[18],&a[11],
 &a[12],&a[13],&a[14],&a[5],
 &a[15],&a[16],&a[17],&a[6]
 ]).output().map_err(|_|"NATIVE359_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE359_REJECTED_HOLD".into())}
 let proof=String::from_utf8(out.stdout).map_err(|_|"NATIVE359_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON359|1|assessment=TWO_SIGNED_ROOT_CHECKPOINTS_HOLD|")||
  !proof.contains(&format!("|pinned_rotations={}|",ra.rotations))||
  !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|x|proof.contains(x)){
   return Err("NATIVE359_BOUNDARY_HOLD".into())}
 if original!=read(p,CAP)?||ra_bytes!=read(Path::new(&a[12]),2048)?||rb_bytes!=read(Path::new(&a[15]),2048)?{
  return Err("SIGNED_EVIDENCE_CHANGED_HOLD".into())}
 let seq=u64::try_from(h.heads.len()).map_err(|_|"SESSION_OVERFLOW_HOLD")?;
 let row=entry(seq,&ra,&digest_a,&digest_b,h.heads.last().ok_or("MISSING_HEAD_HOLD")?)?;
 if original.len()+row.len()>CAP as usize{return Err("LOG_CAPACITY_HOLD".into())}
 let mut file=OpenOptions::new().append(true).open(p).map_err(|_|"APPEND_OPEN_HOLD")?;
 file.write_all(row.as_bytes()).map_err(|_|"APPEND_WRITE_HOLD")?;
 file.sync_all().map_err(|_|"APPEND_SYNC_HOLD")?;
 let after=parse(&read(p,CAP)?)?;if after.heads.len()!=h.heads.len()+1{return Err("POSTWRITE_VALIDATION_HOLD".into())}
 Ok(format!("SAPPHON360|1|receipt=DUAL_SIGNED_SESSION_RECORDED_HOLD|sessions={seq}|rotations={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",ra.rotations))
}
fn run(a:&[String])->Result<String,String>{
 match(a.get(1).map(String::as_str),a.len()){
 (Some("init"),7)=>init(a),
 (Some("audit"),7)=>audit(a),
 (Some("capture"),3)=>capture(Path::new(&a[2])),
 (Some("compare"),7)=>compare(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5],&a[6]),
 (Some("append"),19)=>append(a),
 _=>Err("USAGE init|audit <log> <freeze> <genesis> <witnessA> <witnessB> | capture <log> | compare <log> <anchor> <fixed_pin> <witnessA> <witnessB> | append <log> <freeze> <genesis> <witnessA> <witnessB> <rust359> <registry358> <anchor358> <outside_pin358> <challenge> <receiptA> <sigA> <pubA> <receiptB> <sigB> <pubB> <rust358>".into())
 }}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn c()->Context{Context{freeze:"a".repeat(64),genesis:"b".repeat(64),a:"c".repeat(64),b:"d".repeat(64)}}
 #[test]fn hash_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn repeat_challenge_reject(){let ctx=c();let start=header(&ctx);let h=parse(start.as_bytes()).unwrap();
 let r=Receipt{rotations:2,challenge:"e".repeat(64),anchor:"f".repeat(64)};
 let one=format!("{}{}",start,entry(1,&r,&"1".repeat(64),&"2".repeat(64),&h.heads[0]).unwrap());
 let p=parse(one.as_bytes()).unwrap();assert_eq!(p.heads.len(),2);
 let two=format!("{}{}",one,entry(2,&r,&"3".repeat(64),&"4".repeat(64),&p.heads[1]).unwrap());
 assert!(parse(two.as_bytes()).is_err());}
 #[test]fn checkpoint_inheritance(){let ctx=c();let start=header(&ctx);let h=parse(start.as_bytes()).unwrap();
 let r=Receipt{rotations:2,challenge:"e".repeat(64),anchor:"f".repeat(64)};
 let one=format!("{}{}",start,entry(1,&r,&"1".repeat(64),&"2".repeat(64),&h.heads[0]).unwrap());
 let p=parse(one.as_bytes()).unwrap();assert_eq!(checkpoint(&h,0).unwrap(),checkpoint(&p,0).unwrap());}
}