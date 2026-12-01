//! SAPPHON-371 — cumulative cross-custodian finality history, source-owned HOLD.
//! Every append authenticates two Ed25519 claims with native SAPPHON-370.
//! A fixed external pin is a caller input, not proven independent custody.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const MAX:u64=8*1024*1024;
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|x|x.is_ascii_hexdigit()&&!x.is_ascii_uppercase())}
fn hash(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(h){return Err("SHA_FORMAT_HOLD".into())}Ok(h.into())
}
fn read(p:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"MISSING_EVIDENCE_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("EVIDENCE_TYPE_OR_SIZE_HOLD".into())}
 let mut data=Vec::new();File::open(p).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut data).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if data.len() as u64>limit{return Err("EVIDENCE_CAP_HOLD".into())}Ok(data)
}
fn f<'a>(s:&'a str,key:&str)->Option<&'a str>{s.split('|').find_map(|p|p.strip_prefix(&format!("{key}=")))}
fn count(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"NUMBER_INVALID_HOLD")?;if n.to_string()!=s{return Err("NUMBER_NONCANONICAL_HOLD".into())}Ok(n)}
#[derive(Clone)]
struct Identity{root:String,enroll:String,a:String,b:String}
fn identity(a:&[String])->Result<Identity,String>{
 let c=Identity{root:a[3].clone(),enroll:a[4].clone(),a:a[5].clone(),b:a[6].clone()};
 if ![&c.root,&c.enroll,&c.a,&c.b].iter().all(|x|hex(x))||c.a==c.b||c.root==c.a||c.root==c.b{return Err("ENROLLED_ROLES_INVALID_HOLD".into())}Ok(c)
}
fn genesis(c:&Identity)->String{
 format!("SAPPHON371REGISTRY|1|root={}|enrollment367={}|custodian_a={}|custodian_b={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n",c.root,c.enroll,c.a,c.b)
}
struct Observation{epochs:u64,challenge:String,checkpoint:String,ra:String,rb:String}
fn row(seq:u64,o:&Observation,prior:&str)->Result<String,String>{
 let body=format!("SAPPHON371|1|sequence={seq}|epochs={}|challenge={}|checkpoint369_sha256={}|claim_a_sha256={}|claim_b_sha256={}|previous={prior}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",o.epochs,o.challenge,o.checkpoint,o.ra,o.rb);
 Ok(format!("{body}|sha256={}\n",hash(body.as_bytes())?))
}
struct History{id:Identity,heads:Vec<String>,highwater:Option<u64>,challenges:HashSet<String>,claims:HashSet<String>}
fn parse(raw:&[u8])->Result<History,String>{
 let text=std::str::from_utf8(raw).map_err(|_|"REGISTRY_UTF8_HOLD")?;
 if !text.ends_with('\n'){return Err("REGISTRY_TRUNCATED_HOLD".into())}
 let mut lines=text.lines();let first=lines.next().ok_or("REGISTRY_EMPTY_HOLD")?;
 let id=Identity{root:f(first,"root").ok_or("ROOT_HOLD")?.into(),
 enroll:f(first,"enrollment367").ok_or("ENROLLMENT_HOLD")?.into(),
 a:f(first,"custodian_a").ok_or("A_HOLD")?.into(),
 b:f(first,"custodian_b").ok_or("B_HOLD")?.into()};
 if ![&id.root,&id.enroll,&id.a,&id.b].iter().all(|x|hex(x))||id.a==id.b||id.root==id.a||id.root==id.b||
 first!=genesis(&id).trim_end(){return Err("FROZEN_GENESIS_INVALID_HOLD".into())}
 let mut prev=hash(genesis(&id).as_bytes())?;let mut heads=vec![prev.clone()];
 let mut highwater=None;let mut challenges=HashSet::new();let mut claims=HashSet::new();
 for (i,line) in lines.enumerate(){
  let sequence=u64::try_from(i).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let o=Observation{epochs:count(f(line,"epochs").ok_or("EPOCHS_HOLD")?)?,
   challenge:f(line,"challenge").ok_or("CHALLENGE_HOLD")?.into(),
   checkpoint:f(line,"checkpoint369_sha256").ok_or("CHECKPOINT_HOLD")?.into(),
   ra:f(line,"claim_a_sha256").ok_or("CLAIM_A_HOLD")?.into(),
   rb:f(line,"claim_b_sha256").ok_or("CLAIM_B_HOLD")?.into()};
  if ![&o.challenge,&o.checkpoint,&o.ra,&o.rb].iter().all(|x|hex(x))||
   o.epochs==0||o.ra==o.rb||!challenges.insert(o.challenge.clone())||
   !claims.insert(o.ra.clone())||!claims.insert(o.rb.clone())||
   highwater.is_some_and(|v|o.epochs<=v){return Err("REPLAY_OR_STALE_EPOCH_HOLD".into())}
  if format!("{line}\n")!=row(sequence,&o,&prev)?{return Err("HASH_ANCESTRY_INVALID_HOLD".into())}
  prev=f(line,"sha256").ok_or("ROW_DIGEST_HOLD")?.into();heads.push(prev.clone());highwater=Some(o.epochs);
 }
 Ok(History{id,heads,highwater,challenges,claims})
}
fn same(h:&History,c:&Identity)->Result<(),String>{
 if h.id.root!=c.root||h.id.enroll!=c.enroll||h.id.a!=c.a||h.id.b!=c.b{return Err("ENROLLMENT_SUBSTITUTED_HOLD".into())}Ok(())
}
fn checkpoint(h:&History,n:usize)->Result<String,String>{
 let head=h.heads.get(n).ok_or("HISTORICAL_PREFIX_MISSING_HOLD")?;
 let text=format!("SAPPHON371ANCHOR|1|records={n}|head={head}|root={}|enrollment367={}|custodian_a={}|custodian_b={}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",h.id.root,h.id.enroll,h.id.a,h.id.b);
 Ok(format!("{text}ANCHOR_SHA256|{}\n",hash(text.as_bytes())?))
}
struct Lock(PathBuf);
impl Drop for Lock{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn lock(p:&Path)->Result<Lock,String>{
 let path=PathBuf::from(format!("{}.lock",p.display()));
 let mut file=OpenOptions::new().write(true).create_new(true).open(&path).map_err(|_|"REGISTRY_LOCKED_HOLD")?;
 file.write_all(b"SAPPHON371_LOCK\n").map_err(|_|"LOCK_WRITE_HOLD")?;file.sync_all().map_err(|_|"LOCK_SYNC_HOLD")?;
 Ok(Lock(path))
}
fn init(a:&[String])->Result<String,String>{
 let c=identity(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 let mut file=OpenOptions::new().write(true).create_new(true).open(p).map_err(|_|"REGISTRY_EXISTS_HOLD")?;
 file.write_all(genesis(&c).as_bytes()).map_err(|_|"INIT_WRITE_HOLD")?;file.sync_all().map_err(|_|"INIT_SYNC_HOLD")?;
 Ok("SAPPHON371|1|registry=INITIALIZED|records=0|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw".into())
}
fn audit(a:&[String])->Result<String,String>{
 let c=identity(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;let h=parse(&read(p,MAX)?)?;same(&h,&c)?;
 Ok(format!("SAPPHON371|1|audit=SOURCE_OWNED_FINALITY_CHAIN_VALID|records={}|highwater={}|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",h.heads.len()-1,h.highwater.map_or("NONE".into(),|v|v.to_string())))
}
fn capture(p:&Path)->Result<String,String>{
 let _l=lock(p)?;let h=parse(&read(p,MAX)?)?;let cp=checkpoint(&h,h.heads.len()-1)?;
 Ok(format!("{cp}OUTSIDE_SHA256|{}",hash(cp.as_bytes())?))
}
fn compare(p:&Path,cp:&Path,pin:&str,a:&str,b:&str)->Result<String,String>{
 if ![pin,a,b].iter().all(|s|hex(s)){return Err("PIN_FORMAT_HOLD".into())}
 let _l=lock(p)?;let bytes=read(cp,2048)?;
 if hash(&bytes)?!=pin{return Err("OUTSIDE_ORIGINAL_PIN_CHANGED_HOLD".into())}
 let text=std::str::from_utf8(&bytes).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into())}
 let n=usize::try_from(count(f(text.lines().next().ok_or("CHECKPOINT_EMPTY_HOLD")?,"records").ok_or("CHECKPOINT_INDEX_HOLD")?)?).map_err(|_|"CHECKPOINT_INDEX_OVERFLOW_HOLD")?;
 let before=read(p,MAX)?;let h=parse(&before)?;
 if h.id.a!=a||h.id.b!=b{return Err("ENROLLED_CUSTODIANS_CHANGED_HOLD".into())}
 if bytes!=checkpoint(&h,n)?.as_bytes(){return Err("HISTORICAL_ROLLBACK_OR_FORK_HOLD".into())}
 if before!=read(p,MAX)?||bytes!=read(cp,2048)?{return Err("HISTORICAL_EVIDENCE_RACE_HOLD".into())}
 Ok(format!("SAPPHON371|1|assessment=PINNED_CUSTODIAN_FINALITY_PREFIX_HOLD|pinned_records={n}|current_records={}|outside_pin=CALLER_SUPPLIED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",h.heads.len()-1))
}
fn record(a:&[String])->Result<String,String>{
 // record <registry371> <root> <enroll367> <custodianA> <custodianB> <rust370>
 // <rust369> <history369> <checkpoint369> <outside_pin> <challenge> <epochs>
 // <claimA> <sigA> <pubA> <claimB> <sigB> <pubB>
 if a.len()!=20{return Err("RECORD_ARGUMENTS_HOLD".into())}
 let c=identity(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 let before=read(p,MAX)?;let h=parse(&before)?;same(&h,&c)?;
 let epochs=count(&a[13])?;
 let claim_a=read(Path::new(&a[14]),2048)?;let claim_b=read(Path::new(&a[17]),2048)?;
 let digest_a=hash(&claim_a)?;let digest_b=hash(&claim_b)?;
 if !hex(&a[11])||!hex(&a[12])||epochs==0||digest_a==digest_b||
 h.challenges.contains(&a[12])||h.claims.contains(&digest_a)||h.claims.contains(&digest_b)||
 h.highwater.is_some_and(|last|epochs<=last){return Err("CHALLENGE_REPLAY_OR_STALE_HIGHWATER_HOLD".into())}
 let output=Command::new(&a[7]).arg("verify").args([
 &a[9],&a[10],&a[11],&a[3],&a[4],&a[5],&a[6],&a[8],
 &a[12],&a[13],&a[14],&a[15],&a[16],&a[17],&a[18],&a[19]
 ]).output().map_err(|_|"NATIVE370_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("NATIVE370_SIGNED_FINALITY_REJECTED_HOLD".into())}
 let proof=String::from_utf8(output.stdout).map_err(|_|"NATIVE370_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON370|1|assessment=TWO_SIGNED_HISTORICAL_CUSTODIANS_HOLD|")||
 !proof.contains(&format!("|pinned_epochs={epochs}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|s|proof.contains(s)){
 return Err("NATIVE370_BOUNDARY_HOLD".into())}
 if before!=read(p,MAX)?||claim_a!=read(Path::new(&a[14]),2048)?||claim_b!=read(Path::new(&a[17]),2048)?{return Err("PREWRITE_EVIDENCE_CHANGED_HOLD".into())}
 let seq=u64::try_from(h.heads.len()).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?;
 let o=Observation{epochs,challenge:a[12].clone(),checkpoint:a[11].clone(),ra:digest_a,rb:digest_b};
 let entry=row(seq,&o,h.heads.last().ok_or("HEAD_MISSING_HOLD")?)?;
 if before.len()+entry.len()>MAX as usize{return Err("REGISTRY_CAPACITY_HOLD".into())}
 let mut file=OpenOptions::new().append(true).open(p).map_err(|_|"APPEND_OPEN_HOLD")?;
 file.write_all(entry.as_bytes()).map_err(|_|"APPEND_WRITE_HOLD")?;file.sync_all().map_err(|_|"APPEND_SYNC_HOLD")?;
 let after=parse(&read(p,MAX)?)?;
 if after.heads.len()!=h.heads.len()+1{return Err("POSTWRITE_ANCESTRY_HOLD".into())}
 Ok(format!("SAPPHON371|1|record=TWO_SIGNED_CUSTODIAN_FINALITY_RETAINED_HOLD|records={seq}|epochs={epochs}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("init"),7)=>init(a),(Some("audit"),7)=>audit(a),(Some("capture"),3)=>capture(Path::new(&a[2])),
 (Some("compare"),7)=>compare(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5],&a[6]),
 (Some("record"),20)=>record(a),
 _=>Err("USAGE init|audit <registry371> <root> <enrollment367> <custodianA> <custodianB> | capture <registry371> | compare <registry371> <checkpoint371> <outside_sha256> <custodianA> <custodianB> | record <registry371> <root> <enroll367> <custA> <custB> <rust370> <rust369> <history369> <checkpoint369> <outside_pin> <challenge> <epochs> <claimA> <sigA> <pubA> <claimB> <sigB> <pubB>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn ctx()->Identity{Identity{root:"a".repeat(64),enroll:"b".repeat(64),a:"c".repeat(64),b:"d".repeat(64)}}
 fn o()->Observation{Observation{epochs:1,challenge:"e".repeat(64),checkpoint:"f".repeat(64),ra:"1".repeat(64),rb:"2".repeat(64)}}
 #[test]fn vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn replay_and_pin(){let c=ctx();let base=genesis(&c);let h=parse(base.as_bytes()).unwrap();let v=o();
 let one=format!("{}{}",base,row(1,&v,&h.heads[0]).unwrap());let h1=parse(one.as_bytes()).unwrap();
 assert_eq!(checkpoint(&h,0).unwrap(),checkpoint(&h1,0).unwrap());
 assert!(parse(format!("{}{}",one,row(2,&v,&h1.heads[1]).unwrap()).as_bytes()).is_err());}
}