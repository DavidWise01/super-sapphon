//! SAPPHON-369 — cumulative signed-custody acknowledgments, source-owned HOLD.
//! Append requires full native SAPPHON-368 enrollment/signature qualification.
//! This SHA-256 file chain and local locks are NOT independent custody.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(bytes).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let v=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(v){return Err("SHA_FORMAT_HOLD".into())}Ok(v.into())
}
fn read(p:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"EVIDENCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("EVIDENCE_TYPE_OR_SIZE_HOLD".into())}
 let mut b=Vec::new();File::open(p).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut b).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if b.len() as u64>limit{return Err("EVIDENCE_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{s.split('|').find_map(|x|x.strip_prefix(&format!("{k}=")))}
fn num(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"NUMBER_FORMAT_HOLD")?;if n.to_string()!=s{return Err("NONCANONICAL_NUMBER_HOLD".into())}Ok(n)}
struct Identity{root:String,enroll:String,sa:String,sb:String,ca:String,cb:String,authority:String}
fn id(a:&[String])->Result<Identity,String>{
 let c=Identity{root:a[3].clone(),enroll:a[4].clone(),sa:a[5].clone(),sb:a[6].clone(),ca:a[7].clone(),cb:a[8].clone(),authority:a[9].clone()};
 if ![&c.root,&c.enroll,&c.sa,&c.sb,&c.ca,&c.cb,&c.authority].iter().all(|x|hex(x))||
 c.sa==c.sb||c.ca==c.cb||c.authority==c.ca||c.authority==c.cb{return Err("ENROLLED_IDENTITY_INVALID_HOLD".into())}Ok(c)
}
fn genesis(c:&Identity)->String{
 format!("SAPPHON369REGISTRY|1|root={}|enrollment367={}|signer_a={}|signer_b={}|custodian_a={}|custodian_b={}|authority={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n",c.root,c.enroll,c.sa,c.sb,c.ca,c.cb,c.authority)
}
struct Observation{records:u64,challenge:String,checkpoint:String,enrollment:String,a:String,b:String}
fn row(seq:u64,r:&Observation,prev:&str)->Result<String,String>{
 let body=format!("SAPPHON369|1|sequence={seq}|records={}|challenge={}|checkpoint367_sha256={}|enrollment368_sha256={}|ack_a_sha256={}|ack_b_sha256={}|previous={prev}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",r.records,r.challenge,r.checkpoint,r.enrollment,r.a,r.b);
 Ok(format!("{body}|sha256={}\n",sha(body.as_bytes())?))
}
struct History{id:Identity,heads:Vec<String>,highwater:Option<u64>,seen:HashSet<String>,acknowledgments:HashSet<String>}
fn parse(raw:&[u8])->Result<History,String>{
 let t=std::str::from_utf8(raw).map_err(|_|"REGISTRY_UTF8_HOLD")?;
 if !t.ends_with('\n'){return Err("REGISTRY_TRUNCATED_HOLD".into())}
 let mut lines=t.lines();let header=lines.next().ok_or("REGISTRY_EMPTY_HOLD")?;
 let c=Identity{root:field(header,"root").ok_or("ROOT_MISSING_HOLD")?.into(),
 enroll:field(header,"enrollment367").ok_or("ENROLLMENT_MISSING_HOLD")?.into(),
 sa:field(header,"signer_a").ok_or("SIGNER_A_HOLD")?.into(),
 sb:field(header,"signer_b").ok_or("SIGNER_B_HOLD")?.into(),
 ca:field(header,"custodian_a").ok_or("CUST_A_HOLD")?.into(),
 cb:field(header,"custodian_b").ok_or("CUST_B_HOLD")?.into(),
 authority:field(header,"authority").ok_or("AUTHORITY_HOLD")?.into()};
 if ![&c.root,&c.enroll,&c.sa,&c.sb,&c.ca,&c.cb,&c.authority].iter().all(|x|hex(x))||
 c.sa==c.sb||c.ca==c.cb||c.authority==c.ca||c.authority==c.cb||header!=genesis(&c).trim_end(){
 return Err("REGISTRY_GENESIS_CHANGED_HOLD".into())}
 let mut prev=sha(genesis(&c).as_bytes())?;
 let mut heads=vec![prev.clone()];let mut highwater=None;let mut seen=HashSet::new();let mut acknowledgments=HashSet::new();
 for(i,line) in lines.enumerate(){
  let seq=u64::try_from(i).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let r=Observation{records:num(field(line,"records").ok_or("RECORDS_HOLD")?)?,
  challenge:field(line,"challenge").ok_or("CHALLENGE_HOLD")?.into(),
  checkpoint:field(line,"checkpoint367_sha256").ok_or("CHECKPOINT_HOLD")?.into(),
  enrollment:field(line,"enrollment368_sha256").ok_or("ENROLLMENT_368_HOLD")?.into(),
  a:field(line,"ack_a_sha256").ok_or("ACK_A_HOLD")?.into(),
  b:field(line,"ack_b_sha256").ok_or("ACK_B_HOLD")?.into()};
  if ![&r.challenge,&r.checkpoint,&r.enrollment,&r.a,&r.b].iter().all(|s|hex(s))||
    r.records==0||r.a==r.b||!seen.insert(r.challenge.clone())||
    !acknowledgments.insert(r.a.clone())||!acknowledgments.insert(r.b.clone())||
    highwater.is_some_and(|v|r.records<=v){return Err("REPLAY_OR_STALE_CUSTODY_HOLD".into())}
  if format!("{line}\n")!=row(seq,&r,&prev)?{return Err("HASH_ANCESTRY_INVALID_HOLD".into())}
  prev=field(line,"sha256").ok_or("ROW_HASH_MISSING_HOLD")?.to_owned();
  heads.push(prev.clone());highwater=Some(r.records);
 }
 Ok(History{id:c,heads,highwater,seen,acknowledgments})
}
fn check(h:&History,c:&Identity)->Result<(),String>{
 if h.id.root!=c.root||h.id.enroll!=c.enroll||h.id.sa!=c.sa||h.id.sb!=c.sb||
 h.id.ca!=c.ca||h.id.cb!=c.cb||h.id.authority!=c.authority{return Err("ENROLLED_CUSTODY_REPLACED_HOLD".into())}Ok(())
}
fn checkpoint(h:&History,n:usize)->Result<String,String>{
 let head=h.heads.get(n).ok_or("HISTORY_PREFIX_NOT_FOUND_HOLD")?;
 let first=format!("SAPPHON369ANCHOR|1|acknowledgments={n}|head={head}|root={}|enrollment367={}|signer_a={}|signer_b={}|custodian_a={}|custodian_b={}|authority={}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",h.id.root,h.id.enroll,h.id.sa,h.id.sb,h.id.ca,h.id.cb,h.id.authority);
 Ok(format!("{first}ANCHOR_SHA256|{}\n",sha(first.as_bytes())?))
}
struct Lock(PathBuf);
impl Drop for Lock{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn lock(p:&Path)->Result<Lock,String>{
 let path=PathBuf::from(format!("{}.lock",p.display()));
 let mut file=OpenOptions::new().create_new(true).write(true).open(&path).map_err(|_|"REGISTRY_LOCKED_HOLD")?;
 file.write_all(b"SAPPHON369_LOCK\n").map_err(|_|"LOCK_WRITE_HOLD")?;
 file.sync_all().map_err(|_|"LOCK_SYNC_HOLD")?;Ok(Lock(path))
}
fn init(a:&[String])->Result<String,String>{
 let c=id(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 let mut f=OpenOptions::new().create_new(true).write(true).open(p).map_err(|_|"REGISTRY_EXISTS_HOLD")?;
 f.write_all(genesis(&c).as_bytes()).map_err(|_|"INIT_WRITE_HOLD")?;f.sync_all().map_err(|_|"INIT_SYNC_HOLD")?;
 Ok("SAPPHON369|1|registry=INITIALIZED|acknowledgments=0|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw".into())
}
fn audit(a:&[String])->Result<String,String>{
 let c=id(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 let h=parse(&read(p,CAP)?)?;check(&h,&c)?;
 Ok(format!("SAPPHON369|1|audit=SOURCE_OWNED_CUSTODY_CHAIN_VALID|acknowledgments={}|highwater={}|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",h.heads.len()-1,h.highwater.map_or("NONE".into(),|v|v.to_string())))
}
fn capture(p:&Path)->Result<String,String>{
 let _l=lock(p)?;let h=parse(&read(p,CAP)?)?;let cp=checkpoint(&h,h.heads.len()-1)?;
 Ok(format!("{cp}OUTSIDE_SHA256|{}",sha(cp.as_bytes())?))
}
fn compare(p:&Path,cp:&Path,pin:&str,ca:&str,cb:&str)->Result<String,String>{
 if ![pin,ca,cb].iter().all(|s|hex(s)){return Err("PIN_FORMAT_HOLD".into())}
 let _l=lock(p)?;let receipt=read(cp,2048)?;
 if sha(&receipt)?!=pin{return Err("ORIGINAL_HISTORICAL_PIN_MISMATCH_HOLD".into())}
 let text=std::str::from_utf8(&receipt).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into())}
 let n=usize::try_from(num(field(text.lines().next().ok_or("CHECKPOINT_EMPTY_HOLD")?,"acknowledgments").ok_or("CHECKPOINT_HIGHWATER_HOLD")?)?).map_err(|_|"CHECKPOINT_OVERFLOW_HOLD")?;
 let original=read(p,CAP)?;let h=parse(&original)?;
 if h.id.ca!=ca||h.id.cb!=cb{return Err("ENROLLED_CUSTODIANS_CHANGED_HOLD".into())}
 if receipt!=checkpoint(&h,n)?.as_bytes(){return Err("HISTORICAL_ROLLBACK_OR_FORK_HOLD".into())}
 if original!=read(p,CAP)?||receipt!=read(cp,2048)?{return Err("HISTORICAL_EVIDENCE_RACE_HOLD".into())}
 Ok(format!("SAPPHON369|1|assessment=FIXED_PIN_CUSTODY_ACK_HISTORY_HOLD|pinned_acknowledgments={n}|current_acknowledgments={}|outside_pin=CALLER_SUPPLIED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",h.heads.len()-1))
}
fn record(a:&[String])->Result<String,String>{
 // record <registry369> <root> <enrollment367> <signerA> <signerB> <custA> <custB> <authority>
 // <rust368> <rust367> <history367> <checkpoint367> <outsidepin367> <challenge> <minimum_records>
 // <enrollment368_doc> <enrollment_sig> <authority_pub> <ackA> <sigA> <pubA> <ackB> <sigB> <pubB>
 if a.len()!=26{return Err("RECORD_ARGUMENTS_HOLD".into())}
 let c=id(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 let before=read(p,CAP)?;let h=parse(&before)?;check(&h,&c)?;
 let minimum=num(&a[16])?;
 let enroll=read(Path::new(&a[17]),4096)?;
 let ra=read(Path::new(&a[20]),4096)?;let rb=read(Path::new(&a[23]),4096)?;
 let enroll_hash=sha(&enroll)?;let da=sha(&ra)?;let db=sha(&rb)?;
 if !hex(&a[14])||!hex(&a[15])||minimum==0||da==db||
 h.seen.contains(&a[15])||h.acknowledgments.contains(&da)||h.acknowledgments.contains(&db)||
 h.highwater.is_some_and(|v|minimum<=v){return Err("STALE_HIGHWATER_OR_REPLAY_HOLD".into())}
 let result=Command::new(&a[10]).arg("verify").args([
 &a[12],&a[13],&a[14],&a[3],&a[4],&a[5],&a[6],&a[11],&a[15],&a[16],
 &a[17],&a[18],&a[19],&a[9],&enroll_hash,
 &a[20],&a[21],&a[22],&a[7],&a[23],&a[24],&a[25],&a[8]
 ]).output().map_err(|_|"NATIVE368_UNAVAILABLE_HOLD")?;
 if !result.status.success(){return Err("NATIVE368_CUSTODY_REJECTED_HOLD".into())}
 let proof=String::from_utf8(result.stdout).map_err(|_|"NATIVE368_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON368|1|assessment=ROOT_ENROLLED_TWO_SIGNED_CUSTODY_ACKS_HOLD|")||
 !proof.contains(&format!("|pinned_records={minimum}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|s|proof.contains(s)){return Err("NATIVE368_BOUNDARY_HOLD".into())}
 if before!=read(p,CAP)?||enroll!=read(Path::new(&a[17]),4096)?||
 ra!=read(Path::new(&a[20]),4096)?||rb!=read(Path::new(&a[23]),4096)?{return Err("PREWRITE_SOURCE_CHANGED_HOLD".into())}
 let seq=u64::try_from(h.heads.len()).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?;
 let observation=Observation{records:minimum,challenge:a[15].clone(),checkpoint:a[14].clone(),enrollment:enroll_hash,a:da,b:db};
 let entry=row(seq,&observation,h.heads.last().ok_or("HEAD_MISSING_HOLD")?)?;
 if before.len()+entry.len()>CAP as usize{return Err("REGISTRY_FULL_HOLD".into())}
 let mut file=OpenOptions::new().append(true).open(p).map_err(|_|"APPEND_OPEN_HOLD")?;
 file.write_all(entry.as_bytes()).map_err(|_|"APPEND_WRITE_HOLD")?;file.sync_all().map_err(|_|"APPEND_SYNC_HOLD")?;
 let after=parse(&read(p,CAP)?)?;
 if after.heads.len()!=h.heads.len()+1{return Err("POSTWRITE_HISTORY_INVALID_HOLD".into())}
 Ok(format!("SAPPHON369|1|record=ROOT_SIGNED_CUSTODY_SESSION_RETAINED_HOLD|acknowledgments={seq}|highwater={minimum}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("init"),10)=>init(a),(Some("audit"),10)=>audit(a),
 (Some("capture"),3)=>capture(Path::new(&a[2])),
 (Some("compare"),7)=>compare(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5],&a[6]),
 (Some("record"),26)=>record(a),
 _=>Err("USAGE init|audit <registry> <root> <enroll367> <signerA> <signerB> <custodianA> <custodianB> <authority> | capture <registry> | compare <registry> <checkpoint369> <fixed_pin> <custodianA> <custodianB> | record <registry> <root> <enroll367> <signerA> <signerB> <custodianA> <custodianB> <authority> <rust368> <rust367> <history367> <checkpoint367> <outsidepin> <challenge> <min_records> <enrolldoc> <enrollsig> <authoritypub> <ackA> <sigA> <pubA> <ackB> <sigB> <pubB>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn c()->Identity{Identity{root:"a".repeat(64),enroll:"b".repeat(64),sa:"c".repeat(64),sb:"d".repeat(64),ca:"e".repeat(64),cb:"f".repeat(64),authority:"1".repeat(64)}}
 fn ob()->Observation{Observation{records:1,challenge:"2".repeat(64),checkpoint:"3".repeat(64),enrollment:"4".repeat(64),a:"5".repeat(64),b:"6".repeat(64)}}
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn replay_and_prefix(){let id=c();let first=genesis(&id);let h=parse(first.as_bytes()).unwrap();let r=ob();
 let one=format!("{}{}",first,row(1,&r,&h.heads[0]).unwrap());let p=parse(one.as_bytes()).unwrap();
 assert_eq!(checkpoint(&h,0).unwrap(),checkpoint(&p,0).unwrap());
 assert!(parse(format!("{}{}",one,row(2,&r,&p.heads[1]).unwrap()).as_bytes()).is_err());}
}