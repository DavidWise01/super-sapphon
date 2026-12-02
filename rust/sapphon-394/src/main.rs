//! SAPPHON-394: source-owned persistent authenticated custody-challenge ledger.
//! Each new challenge is authenticated via SAPPHON-393, but two cryptographic
//! signatures and caller-held pins do NOT demonstrate independent custody.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn digest(data:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(data).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let stdout=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let value=stdout.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(value){return Err("SHA_FORMAT_HOLD".into())}Ok(value.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"EVIDENCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("EVIDENCE_TYPE_OR_SIZE_HOLD".into())}
 let mut v=Vec::new();File::open(p).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut v).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if v.len() as u64>cap{return Err("EVIDENCE_CAP_HOLD".into())}Ok(v)
}
fn field<'a>(l:&'a str,k:&str)->Option<&'a str>{l.split('|').find_map(|s|s.strip_prefix(&format!("{k}=")))}
fn number(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"NUMBER_INVALID_HOLD")?;if n.to_string()!=s{return Err("NUMBER_NONCANONICAL_HOLD".into())}Ok(n)}
struct Context{root:String,enroll:String,ca:String,cb:String}
fn context(a:&[String])->Result<Context,String>{
 let c=Context{root:a[3].clone(),enroll:a[4].clone(),ca:a[5].clone(),cb:a[6].clone()};
 if ![&c.root,&c.enroll,&c.ca,&c.cb].iter().all(|v|hex(v))||
 c.ca==c.cb||c.root==c.ca||c.root==c.cb{return Err("FROZEN_CUSTODIAN_IDENTITY_HOLD".into())}Ok(c)
}
fn genesis(c:&Context)->String{
 format!("SAPPHON394LEDGER|1|root={}|enrollment367={}|custodian_a={}|custodian_b={}|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n",c.root,c.enroll,c.ca,c.cb)
}
struct Entry{challenge:String,prior_history:String,next_history:String,prior_archive:String,next_archive:String,a:String,b:String}
fn row(n:u64,e:&Entry,prev:&str)->Result<String,String>{
 let body=format!("SAPPHON394|1|sequence={n}|challenge={}|prior_pin389={}|successor_pin389={}|prior_pin391={}|successor_pin391={}|claim_a_sha256={}|claim_b_sha256={}|previous={prev}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",e.challenge,e.prior_history,e.next_history,e.prior_archive,e.next_archive,e.a,e.b);
 Ok(format!("{body}|sha256={}\n",digest(body.as_bytes())?))
}
struct History{ctx:Context,heads:Vec<String>,nonces:HashSet<String>,responses:HashSet<String>}
fn parse(bytes:&[u8])->Result<History,String>{
 let t=std::str::from_utf8(bytes).map_err(|_|"LEDGER_UTF8_HOLD")?;
 if !t.ends_with('\n'){return Err("LEDGER_TRUNCATED_HOLD".into())}
 let mut lines=t.lines();let header=lines.next().ok_or("LEDGER_EMPTY_HOLD")?;
 let c=Context{root:field(header,"root").ok_or("ROOT_MISSING_HOLD")?.into(),
 enroll:field(header,"enrollment367").ok_or("ENROLLMENT_MISSING_HOLD")?.into(),
 ca:field(header,"custodian_a").ok_or("CUSTODIAN_A_MISSING_HOLD")?.into(),
 cb:field(header,"custodian_b").ok_or("CUSTODIAN_B_MISSING_HOLD")?.into()};
 if ![&c.root,&c.enroll,&c.ca,&c.cb].iter().all(|v|hex(v))||
 c.ca==c.cb||c.root==c.ca||c.root==c.cb||header!=genesis(&c).trim_end(){
  return Err("LEDGER_GENESIS_REPLACED_HOLD".into())}
 let mut previous=digest(genesis(&c).as_bytes())?;
 let mut heads=vec![previous.clone()];let mut nonces=HashSet::new();let mut responses=HashSet::new();
 for (i,line) in lines.enumerate(){
  let n=u64::try_from(i).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let e=Entry{challenge:field(line,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.into(),
  prior_history:field(line,"prior_pin389").ok_or("PRIOR_HISTORY_PIN_MISSING_HOLD")?.into(),
  next_history:field(line,"successor_pin389").ok_or("NEXT_HISTORY_PIN_MISSING_HOLD")?.into(),
  prior_archive:field(line,"prior_pin391").ok_or("PRIOR_ARCHIVE_PIN_MISSING_HOLD")?.into(),
  next_archive:field(line,"successor_pin391").ok_or("NEXT_ARCHIVE_PIN_MISSING_HOLD")?.into(),
  a:field(line,"claim_a_sha256").ok_or("RESPONSE_A_MISSING_HOLD")?.into(),
  b:field(line,"claim_b_sha256").ok_or("RESPONSE_B_MISSING_HOLD")?.into()};
  if ![&e.challenge,&e.prior_history,&e.next_history,&e.prior_archive,&e.next_archive,&e.a,&e.b].iter().all(|s|hex(s))||
   e.a==e.b||!nonces.insert(e.challenge.clone())||
   !responses.insert(e.a.clone())||!responses.insert(e.b.clone()){
   return Err("NONCE_OR_RESPONSE_REPLAY_HOLD".into())}
  if format!("{line}\n")!=row(n,&e,&previous)?{return Err("HASH_ANCESTRY_INVALID_HOLD".into())}
  previous=field(line,"sha256").ok_or("CHAIN_HEAD_MISSING_HOLD")?.into();
  heads.push(previous.clone());
 }
 Ok(History{ctx:c,heads,nonces,responses})
}
fn same(h:&History,c:&Context)->Result<(),String>{
 if h.ctx.root!=c.root||h.ctx.enroll!=c.enroll||h.ctx.ca!=c.ca||h.ctx.cb!=c.cb{
  return Err("CUSTODIAN_ENROLLMENT_CHANGED_HOLD".into())}Ok(())
}
fn anchor(h:&History,i:usize)->Result<String,String>{
 let head=h.heads.get(i).ok_or("ORIGINAL_PREFIX_NOT_PRESENT_HOLD")?;
 let first=format!("SAPPHON394ANCHOR|1|challenges={i}|head={head}|root={}|enrollment367={}|custodian_a={}|custodian_b={}|retention=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",h.ctx.root,h.ctx.enroll,h.ctx.ca,h.ctx.cb);
 Ok(format!("{first}ANCHOR_SHA256|{}\n",digest(first.as_bytes())?))
}
struct Lock(PathBuf);
impl Drop for Lock{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn lock(p:&Path)->Result<Lock,String>{
 let path=PathBuf::from(format!("{}.lock",p.display()));
 let mut file=OpenOptions::new().write(true).create_new(true).open(&path).map_err(|_|"LEDGER_LOCKED_HOLD")?;
 file.write_all(b"SAPPHON394_LOCK\n").map_err(|_|"LOCK_WRITE_HOLD")?;
 file.sync_all().map_err(|_|"LOCK_SYNC_HOLD")?;Ok(Lock(path))
}
fn init(a:&[String])->Result<String,String>{
 let c=context(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 let mut file=OpenOptions::new().write(true).create_new(true).open(p).map_err(|_|"LEDGER_EXISTS_HOLD")?;
 file.write_all(genesis(&c).as_bytes()).map_err(|_|"INIT_WRITE_HOLD")?;file.sync_all().map_err(|_|"INIT_SYNC_HOLD")?;
 Ok("SAPPHON394|1|registry=INITIALIZED|challenges=0|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw".into())
}
fn audit(a:&[String])->Result<String,String>{
 let c=context(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 let h=parse(&read(p,CAP)?)?;same(&h,&c)?;
 Ok(format!("SAPPHON394|1|audit=SOURCE_OWNED_CHALLENGE_CHAIN_VALID|challenges={}|head={}|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",h.heads.len()-1,h.heads.last().ok_or("HEAD_MISSING_HOLD")?))
}
fn capture(p:&Path)->Result<String,String>{
 let _l=lock(p)?;let h=parse(&read(p,CAP)?)?;let receipt=anchor(&h,h.heads.len()-1)?;
 Ok(format!("{receipt}OUTSIDE_SHA256|{}",digest(receipt.as_bytes())?))
}
fn compare(p:&Path,cp:&Path,pin:&str,ca:&str,cb:&str)->Result<String,String>{
 if ![pin,ca,cb].iter().all(|v|hex(v)){return Err("PIN_FORMAT_HOLD".into())}
 let _l=lock(p)?;let bytes=read(cp,2048)?;
 if digest(&bytes)?!=pin{return Err("FIXED_OUTSIDE_PIN_CHANGED_HOLD".into())}
 let text=std::str::from_utf8(&bytes).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into())}
 let n=usize::try_from(number(field(text.lines().next().ok_or("CHECKPOINT_EMPTY_HOLD")?,"challenges").ok_or("CHECKPOINT_COUNT_MISSING_HOLD")?)?).map_err(|_|"CHECKPOINT_OVERFLOW_HOLD")?;
 let before=read(p,CAP)?;let h=parse(&before)?;
 if h.ctx.ca!=ca||h.ctx.cb!=cb{return Err("ORIGINAL_CUSTODIANS_CHANGED_HOLD".into())}
 if bytes!=anchor(&h,n)?.as_bytes(){return Err("CROSS_SESSION_ROLLBACK_OR_FORK_HOLD".into())}
 if before!=read(p,CAP)?||bytes!=read(cp,2048)?{return Err("SOURCE_CHANGED_DURING_COMPARE_HOLD".into())}
 Ok(format!("SAPPHON394|1|assessment=FIXED_NONCE_LEDGER_PREFIX_HOLD|pinned_challenges={n}|current_challenges={}|outside_pin=CALLER_SUPPLIED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",h.heads.len()-1))
}
fn record(a:&[String])->Result<String,String>{
 // record <ledger394> <root> <enroll367> <ca> <cb> <rust393>
 // <22 original SAPPHON-392 verify args> <fresh_nonce> <claimA> <sigA> <pubA> <claimB> <sigB> <pubB>
 if a.len()!=37{return Err("RECORD_ARGUMENTS_HOLD".into())}
 let c=context(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 let pins=[&a[10],&a[13],&a[25],&a[29],&a[30]];
 if !pins.iter().all(|v|hex(v)){return Err("ORIGINAL_PINS_OR_NONCE_HOLD".into())}
 if a[14]!=c.root||a[15]!=c.enroll||a[16]!=c.ca||a[17]!=c.cb{
  return Err("CUSTODIAN_ENROLLMENT_CHANGED_HOLD".into())}
 let original=read(p,CAP)?;let h=parse(&original)?;same(&h,&c)?;
 let ar=read(Path::new(&a[31]),2048)?;let br=read(Path::new(&a[34]),2048)?;
 let ar_hash=digest(&ar)?;let br_hash=digest(&br)?;
 if ar_hash==br_hash||h.nonces.contains(&a[30])||h.responses.contains(&ar_hash)||h.responses.contains(&br_hash){
  return Err("PERSISTENT_NONCE_OR_SIGNED_CLAIM_REPLAY_HOLD".into())}
 let result=Command::new(&a[7]).arg("verify").args(a[8..37].iter())
  .output().map_err(|_|"NATIVE393_UNAVAILABLE_HOLD")?;
 if !result.status.success(){return Err("NATIVE393_CROSS_EPOCH_CUSTODY_REJECTED_HOLD".into())}
 let proof=String::from_utf8(result.stdout).map_err(|_|"NATIVE393_PROOF_UTF8_HOLD")?;
 if proof.lines().count()!=1||
 !proof.starts_with("SAPPHON393|1|assessment=TWO_SIGNED_FROZEN_ARCHIVE_SUCCESSION_COMMITMENTS_HOLD|")||
 !["|authenticated_signers=2|","|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|v|proof.contains(v)){
  return Err("NATIVE393_CONSTITUTION_HOLD".into())}
 if original!=read(p,CAP)?||ar!=read(Path::new(&a[31]),2048)?||br!=read(Path::new(&a[34]),2048)?{
  return Err("SOURCE_CHANGED_BEFORE_APPEND_HOLD".into())}
 let seq=u64::try_from(h.heads.len()).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?;
 let entry=Entry{challenge:a[30].clone(),prior_history:a[10].clone(),next_history:a[13].clone(),
 prior_archive:a[25].clone(),next_archive:a[29].clone(),a:ar_hash,b:br_hash};
 let next=row(seq,&entry,h.heads.last().ok_or("NO_HEAD_HOLD")?)?;
 if original.len()+next.len()>CAP as usize{return Err("LEDGER_CAPACITY_HOLD".into())}
 let mut file=OpenOptions::new().append(true).open(p).map_err(|_|"APPEND_OPEN_HOLD")?;
 file.write_all(next.as_bytes()).map_err(|_|"APPEND_WRITE_HOLD")?;file.sync_all().map_err(|_|"APPEND_SYNC_HOLD")?;
 let after=parse(&read(p,CAP)?)?;
 if after.heads.len()!=h.heads.len()+1{return Err("POSTWRITE_LEDGER_REJECTED_HOLD".into())}
 Ok(format!("SAPPHON394|1|record=SIGNED_ARCHIVE_SUCCESSION_NONCE_RETAINED_HOLD|sequence={seq}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn run(a:&[String])->Result<String,String>{match (a.get(1).map(String::as_str),a.len()){
 (Some("init"),7)=>init(a),(Some("audit"),7)=>audit(a),
 (Some("capture"),3)=>capture(Path::new(&a[2])),
 (Some("compare"),7)=>compare(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5],&a[6]),
 (Some("record"),37)=>record(a),
 _=>Err("USAGE init|audit <ledger394> <root> <enroll367> <ca> <cb> | capture <ledger394> | compare <ledger394> <checkpoint394> <original_pin> <ca> <cb> | record <ledger394> <root> <enroll367> <ca> <cb> <rust393> <22 SAPPHON-392 verify args> <nonce> <claimA> <sigA> <pubA> <claimB> <sigB> <pubB>".into())
}}
fn main(){let args:Vec<_>=env::args().collect();match run(&args){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn c()->Context{Context{root:"a".repeat(64),enroll:"b".repeat(64),ca:"c".repeat(64),cb:"d".repeat(64)}}
 fn e()->Entry{Entry{challenge:"e".repeat(64),prior_history:"f".repeat(64),next_history:"1".repeat(64),prior_archive:"4".repeat(64),next_archive:"5".repeat(64),a:"2".repeat(64),b:"3".repeat(64)}}
 #[test]fn sha256_vector(){assert_eq!(digest(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn historical_prefix_and_replay(){let ctx=c();let first=genesis(&ctx);let h=parse(first.as_bytes()).unwrap();let item=e();
 let one=format!("{}{}",first,row(1,&item,&h.heads[0]).unwrap());let after=parse(one.as_bytes()).unwrap();
 assert_eq!(anchor(&h,0).unwrap(),anchor(&after,0).unwrap());
 assert!(parse(format!("{}{}",one,row(2,&item,&after.heads[1]).unwrap()).as_bytes()).is_err());}
}