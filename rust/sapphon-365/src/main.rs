//! SAPPHON-365 — pinned two-witness revocation checkpoint history, source-owned HOLD.
//! Native SAPPHON-364 validates Ed25519 claims before append. A local chain cannot
//! establish independent custody, protected finality, or recovery authority.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn ishex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn digest(data:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(data).map_err(|_|"SHA_WRITE_HOLD")?;
 let out=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !out.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let s=String::from_utf8(out.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let v=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !ishex(v){return Err("SHA_FORMAT_HOLD".into())}Ok(v.to_owned())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"MISSING_EVIDENCE_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("INVALID_FILE_TYPE_OR_SIZE_HOLD".into())}
 let mut v=Vec::new();File::open(p).map_err(|_|"OPEN_HOLD")?.take(cap+1).read_to_end(&mut v).map_err(|_|"READ_HOLD")?;
 if v.len() as u64>cap{return Err("CAPACITY_HOLD".into())}Ok(v)
}
fn f<'a>(line:&'a str,key:&str)->Option<&'a str>{line.split('|').find_map(|segment|segment.strip_prefix(&format!("{key}=")))}
fn n(s:&str)->Result<u64,String>{let a=s.parse::<u64>().map_err(|_|"NUMBER_INVALID_HOLD")?;if a.to_string()!=s{return Err("NUMBER_NONCANONICAL_HOLD".into())}Ok(a)}
struct Identity{root:String,enrollment:String,a:String,b:String}
fn ctx(a:&[String])->Result<Identity,String>{
 let c=Identity{root:a[3].clone(),enrollment:a[4].clone(),a:a[5].clone(),b:a[6].clone()};
 if ![&c.root,&c.enrollment,&c.a,&c.b].iter().all(|s|ishex(s))||c.root==c.a||c.root==c.b||c.a==c.b{return Err("ROOT_OR_ENROLLMENT_INVALID_HOLD".into())}Ok(c)
}
fn genesis(c:&Identity)->String{
 format!("SAPPHON365LOG|1|root={}|enrollment_sha256={}|witness_a={}|witness_b={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n",c.root,c.enrollment,c.a,c.b)
}
struct Observation{revocations:u64,challenge:String,checkpoint:String,ra:String,rb:String}
fn row(seq:u64,o:&Observation,previous:&str)->Result<String,String>{
 let body=format!("SAPPHON365|1|sequence={seq}|revocations={}|challenge={}|checkpoint_sha256={}|receipt_a_sha256={}|receipt_b_sha256={}|previous={previous}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",o.revocations,o.challenge,o.checkpoint,o.ra,o.rb);
 Ok(format!("{body}|sha256={}\n",digest(body.as_bytes())?))
}
struct History{id:Identity,heads:Vec<String>,revs:Vec<Option<u64>>,challenges:HashSet<String>,receipts:HashSet<String>}
fn parse(raw:&[u8])->Result<History,String>{
 let text=std::str::from_utf8(raw).map_err(|_|"LOG_UTF8_HOLD")?;
 if !text.ends_with('\n'){return Err("LOG_TRUNCATED_HOLD".into())}
 let mut lines=text.lines();let first=lines.next().ok_or("LOG_EMPTY_HOLD")?;
 let id=Identity{root:f(first,"root").ok_or("ROOT_MISSING_HOLD")?.to_owned(),
 enrollment:f(first,"enrollment_sha256").ok_or("ENROLLMENT_MISSING_HOLD")?.to_owned(),
 a:f(first,"witness_a").ok_or("WITNESS_A_MISSING_HOLD")?.to_owned(),
 b:f(first,"witness_b").ok_or("WITNESS_B_MISSING_HOLD")?.to_owned()};
 if ![&id.root,&id.enrollment,&id.a,&id.b].iter().all(|s|ishex(s))||id.root==id.a||id.root==id.b||id.a==id.b||
 first!=genesis(&id).trim_end(){return Err("GENESIS_REPLACED_HOLD".into())}
 let mut prior=digest(genesis(&id).as_bytes())?;
 let mut heads=vec![prior.clone()];let mut revs=vec![None];
 let mut challenges=HashSet::new();let mut receipts=HashSet::new();let mut highwater=None;
 for(i,l) in lines.enumerate(){
  let seq=u64::try_from(i).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let obs=Observation{
   revocations:n(f(l,"revocations").ok_or("REVOCATIONS_MISSING_HOLD")?)?,
   challenge:f(l,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.to_owned(),
   checkpoint:f(l,"checkpoint_sha256").ok_or("CHECKPOINT_MISSING_HOLD")?.to_owned(),
   ra:f(l,"receipt_a_sha256").ok_or("RECEIPT_A_MISSING_HOLD")?.to_owned(),
   rb:f(l,"receipt_b_sha256").ok_or("RECEIPT_B_MISSING_HOLD")?.to_owned(),
  };
  if ![&obs.challenge,&obs.checkpoint,&obs.ra,&obs.rb].iter().all(|s|ishex(s))||
     obs.ra==obs.rb||!challenges.insert(obs.challenge.clone())||
     !receipts.insert(obs.ra.clone())||!receipts.insert(obs.rb.clone())||
     highwater.is_some_and(|last|obs.revocations<=last){
   return Err("REPLAY_DUPLICATE_OR_STALE_HOLD".into())}
  if format!("{l}\n")!=row(seq,&obs,&prior)?{return Err("HASH_ANCESTRY_REJECTED_HOLD".into())}
  prior=f(l,"sha256").ok_or("HASH_MISSING_HOLD")?.to_owned();
  heads.push(prior.clone());revs.push(Some(obs.revocations));highwater=Some(obs.revocations);
 }
 Ok(History{id,heads,revs,challenges,receipts})
}
fn same(h:&History,c:&Identity)->Result<(),String>{
 if h.id.root!=c.root||h.id.enrollment!=c.enrollment||h.id.a!=c.a||h.id.b!=c.b{return Err("ENROLLMENT_SUBSTITUTED_HOLD".into())}Ok(())
}
fn anchor(h:&History,index:usize)->Result<String,String>{
 let head=h.heads.get(index).ok_or("HISTORICAL_SESSION_MISSING_HOLD")?;
 let rev=h.revs.get(index).ok_or("HISTORICAL_REVOCATION_MISSING_HOLD")?.map_or("NONE".into(),|v|v.to_string());
 let first=format!("SAPPHON365ANCHOR|1|sessions={index}|revocations={rev}|head={head}|root={}|enrollment_sha256={}|witness_a={}|witness_b={}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",h.id.root,h.id.enrollment,h.id.a,h.id.b);
 Ok(format!("{first}ANCHOR_SHA256|{}\n",digest(first.as_bytes())?))
}
struct Guard(PathBuf);
impl Drop for Guard{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn lock(p:&Path)->Result<Guard,String>{
 let l=PathBuf::from(format!("{}.lock",p.display()));
 let mut file=OpenOptions::new().create_new(true).write(true).open(&l).map_err(|_|"REGISTRY_LOCKED_HOLD")?;
 file.write_all(b"SAPPHON365_LOCK\n").map_err(|_|"LOCK_WRITE_HOLD")?;
 file.sync_all().map_err(|_|"LOCK_SYNC_HOLD")?;Ok(Guard(l))
}
fn init(a:&[String])->Result<String,String>{
 let c=ctx(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 let mut file=OpenOptions::new().create_new(true).write(true).open(p).map_err(|_|"HISTORY_EXISTS_HOLD")?;
 file.write_all(genesis(&c).as_bytes()).map_err(|_|"INIT_WRITE_HOLD")?;
 file.sync_all().map_err(|_|"INIT_SYNC_HOLD")?;
 Ok("SAPPHON365|1|history=INITIALIZED|sessions=0|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw".into())
}
fn audit(a:&[String])->Result<String,String>{
 let c=ctx(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 let h=parse(&read(p,CAP)?)?;same(&h,&c)?;
 Ok(format!("SAPPHON365|1|audit=LOCAL_SIGNED_RECEIPT_CHAIN_VALID|sessions={}|head={}|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",h.heads.len()-1,h.heads.last().ok_or("HISTORY_HEAD_HOLD")?))
}
fn capture(p:&Path)->Result<String,String>{
 let _l=lock(p)?;let h=parse(&read(p,CAP)?)?;
 let receipt=anchor(&h,h.heads.len()-1)?;
 Ok(format!("{receipt}OUTSIDE_SHA256|{}",digest(receipt.as_bytes())?))
}
fn compare(p:&Path,checkpoint:&Path,expected:&str,a:&str,b:&str)->Result<String,String>{
 if ![expected,a,b].iter().all(|v|ishex(v)){return Err("PIN_FORMAT_HOLD".into())}
 let _l=lock(p)?;let receipt=read(checkpoint,2048)?;
 if digest(&receipt)?!=expected{return Err("EXTERNALLY_PINNED_HASH_MISMATCH_HOLD".into())}
 let t=std::str::from_utf8(&receipt).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into())}
 let index=usize::try_from(n(f(t.lines().next().ok_or("CHECKPOINT_EMPTY_HOLD")?,"sessions").ok_or("CHECKPOINT_SESSION_MISSING_HOLD")?)?).map_err(|_|"SESSION_OVERFLOW_HOLD")?;
 let original=read(p,CAP)?;let h=parse(&original)?;
 if h.id.a!=a||h.id.b!=b{return Err("HISTORICAL_ENROLLMENT_CHANGED_HOLD".into())}
 if receipt!=anchor(&h,index)?.as_bytes(){return Err("ROLLBACK_OR_SIGNED_FORK_HOLD".into())}
 if original!=read(p,CAP)?||receipt!=read(checkpoint,2048)?{return Err("SOURCE_RACE_HOLD".into())}
 Ok(format!("SAPPHON365|1|assessment=PINNED_CROSS_SESSION_WITNESS_FINALITY_HOLD|pinned_sessions={index}|current_sessions={}|outside_pin=CALLER_SUPPLIED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",h.heads.len()-1))
}
fn record(a:&[String])->Result<String,String>{
 // record <history365> <root> <enroll> <witnessA> <witnessB> <rust364> <rust363>
 // <registry363> <anchor363> <outside_pin> <challenge> <minimum_revocations>
 // <receiptA> <sigA> <pubA> <receiptB> <sigB> <pubB>
 if a.len()!=20{return Err("RECORD_ARGUMENTS_HOLD".into())}
 let c=ctx(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 if !ishex(&a[12])||!ishex(&a[11]){return Err("HISTORICAL_CONTEXT_INVALID_HOLD".into())}
 let minimum=n(&a[13])?;
 let before=read(p,CAP)?;let h=parse(&before)?;same(&h,&c)?;
 let raw_a=read(Path::new(&a[14]),2048)?;let raw_b=read(Path::new(&a[17]),2048)?;
 let a_hash=digest(&raw_a)?;let b_hash=digest(&raw_b)?;
 if a_hash==b_hash||h.receipts.contains(&a_hash)||h.receipts.contains(&b_hash)||h.challenges.contains(&a[12])||
    h.revs.last().copied().flatten().is_some_and(|v|minimum<=v){return Err("REPLAY_OR_STALE_WITNESS_HOLD".into())}
 let args=[&a[9],&a[10],&a[11],&a[3],&a[4],&a[8],&a[12],&a[13],
  &a[14],&a[15],&a[16],&a[5],&a[17],&a[18],&a[19],&a[6]];
 let output=Command::new(&a[7]).arg("verify").args(args).output().map_err(|_|"NATIVE364_MISSING_HOLD")?;
 if !output.status.success(){return Err("NATIVE364_SIGNED_CHECKPOINT_REJECTED_HOLD".into())}
 let proof=String::from_utf8(output.stdout).map_err(|_|"NATIVE364_UTF8_HOLD")?;
 if proof.lines().count()!=1||
 !proof.starts_with("SAPPHON364|1|assessment=TWO_SIGNED_REVOCATION_CHECKPOINTS_HOLD|")||
 !proof.contains(&format!("|pinned_revocations={minimum}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|s|proof.contains(s)){
 return Err("NATIVE364_CONSTITUTION_HOLD".into())}
 if before!=read(p,CAP)?||raw_a!=read(Path::new(&a[14]),2048)?||raw_b!=read(Path::new(&a[17]),2048)?{
 return Err("PREWRITE_SOURCE_RACE_HOLD".into())}
 let index=u64::try_from(h.heads.len()).map_err(|_|"INDEX_OVERFLOW_HOLD")?;
 let o=Observation{revocations:minimum,challenge:a[12].clone(),checkpoint:a[11].clone(),ra:a_hash,rb:b_hash};
 let next=row(index,&o,h.heads.last().ok_or("NO_HEAD_HOLD")?)?;
 if before.len()+next.len()>CAP as usize{return Err("HISTORY_FULL_HOLD".into())}
 let mut file=OpenOptions::new().append(true).open(p).map_err(|_|"APPEND_OPEN_HOLD")?;
 file.write_all(next.as_bytes()).map_err(|_|"APPEND_WRITE_HOLD")?;file.sync_all().map_err(|_|"APPEND_SYNC_HOLD")?;
 let after=parse(&read(p,CAP)?)?;
 if after.heads.len()!=h.heads.len()+1{return Err("POSTWRITE_CHAIN_HOLD".into())}
 Ok(format!("SAPPHON365|1|record=TWO_SIGNED_CHECKPOINTS_RETAINED_HOLD|sessions={index}|revocations={minimum}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn run(a:&[String])->Result<String,String>{match (a.get(1).map(String::as_str),a.len()){
 (Some("init"),7)=>init(a),(Some("audit"),7)=>audit(a),
 (Some("capture"),3)=>capture(Path::new(&a[2])),
 (Some("compare"),7)=>compare(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5],&a[6]),
 (Some("record"),20)=>record(a),
 _=>Err("USAGE init|audit <history365> <root> <enroll> <witnessA> <witnessB> | capture <history365> | compare <history365> <checkpoint365> <fixed_outside_sha256> <witnessA> <witnessB> | record <history365> <root> <enroll> <witnessA> <witnessB> <rust364> <rust363> <registry363> <anchor363> <fixed_outside_sha256> <challenge> <minimum_revocations> <receiptA> <sigA> <pubA> <receiptB> <sigB> <pubB>".into())
}}
fn main(){let args:Vec<_>=env::args().collect();match run(&args){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn ident()->Identity{Identity{root:"a".repeat(64),enrollment:"b".repeat(64),a:"c".repeat(64),b:"d".repeat(64)}}
 fn obs()->Observation{Observation{revocations:1,challenge:"e".repeat(64),checkpoint:"f".repeat(64),ra:"1".repeat(64),rb:"2".repeat(64)}}
 #[test]fn sha_vector(){assert_eq!(digest(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn challenge_and_highwater_replay(){let id=ident();let first=genesis(&id);let h=parse(first.as_bytes()).unwrap();let observation=obs();
 let one=format!("{}{}",first,row(1,&observation,&h.heads[0]).unwrap());
 let history=parse(one.as_bytes()).unwrap();assert_eq!(history.heads.len(),2);
 let two=format!("{}{}",one,row(2,&observation,&history.heads[1]).unwrap());assert!(parse(two.as_bytes()).is_err());}
 #[test]fn prefix_survives_append(){let id=ident();let first=genesis(&id);let h=parse(first.as_bytes()).unwrap();let one=format!("{}{}",first,row(1,&obs(),&h.heads[0]).unwrap());assert_eq!(anchor(&h,0).unwrap(),anchor(&parse(one.as_bytes()).unwrap(),0).unwrap());}
}