//! SAPPHON-367: cumulative source-owned signed-finality receipts, pinned historical prefix.
//! Native 366 qualifies two signatures before append. No independent external custody.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const LIMIT:u64=8*1024*1024;
fn ishex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn hash(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(bytes).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILED_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let v=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !ishex(v){return Err("SHA_FORMAT_HOLD".into())}Ok(v.to_owned())
}
fn read(p:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"EVIDENCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("EVIDENCE_TYPE_OR_SIZE_HOLD".into())}
 let mut b=Vec::new();File::open(p).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut b).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if b.len() as u64>limit{return Err("EVIDENCE_CAP_HOLD".into())}Ok(b)
}
fn f<'a>(l:&'a str,k:&str)->Option<&'a str>{l.split('|').find_map(|v|v.strip_prefix(&format!("{k}=")))}
fn number(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"NONCANONICAL_NUMBER_HOLD")?;if n.to_string()!=s{return Err("NONCANONICAL_NUMBER_HOLD".into())}Ok(n)}
#[derive(Clone)]
struct Identity{root:String,enroll:String,wa:String,wb:String,sa:String,sb:String}
fn identity(a:&[String])->Result<Identity,String>{
 let c=Identity{root:a[3].clone(),enroll:a[4].clone(),wa:a[5].clone(),wb:a[6].clone(),sa:a[7].clone(),sb:a[8].clone()};
 if ![&c.root,&c.enroll,&c.wa,&c.wb,&c.sa,&c.sb].iter().all(|s|ishex(s))||
 c.wa==c.wb||c.sa==c.sb||c.root==c.sa||c.root==c.sb{return Err("ENROLLMENT_OR_ROLES_HOLD".into())}Ok(c)
}
fn genesis(c:&Identity)->String{
 format!("SAPPHON367REGISTRY|1|root={}|enrollment_sha256={}|witness_a={}|witness_b={}|signer_a={}|signer_b={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n",c.root,c.enroll,c.wa,c.wb,c.sa,c.sb)
}
struct Record{sessions:u64,challenge:String,checkpoint:String,ra:String,rb:String}
fn line(seq:u64,r:&Record,prior:&str)->Result<String,String>{
 let body=format!("SAPPHON367|1|sequence={seq}|sessions={}|challenge={}|checkpoint365_sha256={}|receipt_a_sha256={}|receipt_b_sha256={}|previous={prior}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",r.sessions,r.challenge,r.checkpoint,r.ra,r.rb);
 Ok(format!("{body}|sha256={}\n",hash(body.as_bytes())?))
}
struct History{c:Identity,heads:Vec<String>,highwater:Option<u64>,challenges:HashSet<String>,receipts:HashSet<String>}
fn parse(bytes:&[u8])->Result<History,String>{
 let t=std::str::from_utf8(bytes).map_err(|_|"REGISTRY_UTF8_HOLD")?;
 if !t.ends_with('\n'){return Err("REGISTRY_TRUNCATED_HOLD".into())}
 let mut it=t.lines();let hdr=it.next().ok_or("REGISTRY_EMPTY_HOLD")?;
 let c=Identity{root:f(hdr,"root").ok_or("ROOT_HOLD")?.into(),
 enroll:f(hdr,"enrollment_sha256").ok_or("ENROLL_HOLD")?.into(),
 wa:f(hdr,"witness_a").ok_or("WA_HOLD")?.into(),wb:f(hdr,"witness_b").ok_or("WB_HOLD")?.into(),
 sa:f(hdr,"signer_a").ok_or("SA_HOLD")?.into(),sb:f(hdr,"signer_b").ok_or("SB_HOLD")?.into()};
 if ![&c.root,&c.enroll,&c.wa,&c.wb,&c.sa,&c.sb].iter().all(|s|ishex(s))||
 c.wa==c.wb||c.sa==c.sb||c.root==c.sa||c.root==c.sb||hdr!=genesis(&c).trim_end(){
 return Err("GENESIS_REPLACED_HOLD".into())}
 let mut prior=hash(genesis(&c).as_bytes())?;
 let mut heads=vec![prior.clone()];let mut highwater=None;
 let mut challenges=HashSet::new();let mut receipts=HashSet::new();
 for(i,row) in it.enumerate(){
  let seq=u64::try_from(i).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let r=Record{sessions:number(f(row,"sessions").ok_or("SESSION_HOLD")?)?,
   challenge:f(row,"challenge").ok_or("CHALLENGE_HOLD")?.into(),
   checkpoint:f(row,"checkpoint365_sha256").ok_or("CHECKPOINT_HOLD")?.into(),
   ra:f(row,"receipt_a_sha256").ok_or("RA_HOLD")?.into(),
   rb:f(row,"receipt_b_sha256").ok_or("RB_HOLD")?.into()};
  if ![&r.challenge,&r.checkpoint,&r.ra,&r.rb].iter().all(|s|ishex(s))||
  r.ra==r.rb||!challenges.insert(r.challenge.clone())||
  !receipts.insert(r.ra.clone())||!receipts.insert(r.rb.clone())||
  highwater.is_some_and(|v|r.sessions<=v)||r.sessions==0{return Err("REPLAY_OR_STALE_HIGHWATER_HOLD".into())}
  if format!("{row}\n")!=line(seq,&r,&prior)?{return Err("ANCESTRY_REJECTED_HOLD".into())}
  prior=f(row,"sha256").ok_or("ROW_SHA_MISSING_HOLD")?.into();
  heads.push(prior.clone());highwater=Some(r.sessions);
 }
 Ok(History{c,heads,highwater,challenges,receipts})
}
fn same(c:&Identity,h:&History)->Result<(),String>{
 if c.root!=h.c.root||c.enroll!=h.c.enroll||c.wa!=h.c.wa||c.wb!=h.c.wb||c.sa!=h.c.sa||c.sb!=h.c.sb{return Err("FROZEN_ENROLLMENT_CHANGED_HOLD".into())}Ok(())
}
fn checkpoint(h:&History,n:usize)->Result<String,String>{
 let head=h.heads.get(n).ok_or("HISTORICAL_PREFIX_MISSING_HOLD")?;
 let body=format!("SAPPHON367ANCHOR|1|records={n}|head={head}|root={}|enrollment_sha256={}|witness_a={}|witness_b={}|signer_a={}|signer_b={}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",h.c.root,h.c.enroll,h.c.wa,h.c.wb,h.c.sa,h.c.sb);
 Ok(format!("{body}ANCHOR_SHA256|{}\n",hash(body.as_bytes())?))
}
struct Guard(PathBuf);
impl Drop for Guard{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn guard(p:&Path)->Result<Guard,String>{
 let l=PathBuf::from(format!("{}.lock",p.display()));
 let mut f=OpenOptions::new().create_new(true).write(true).open(&l).map_err(|_|"REGISTRY_LOCKED_HOLD")?;
 f.write_all(b"SAPPHON367_LOCK\n").map_err(|_|"LOCK_WRITE_HOLD")?;f.sync_all().map_err(|_|"LOCK_SYNC_HOLD")?;
 Ok(Guard(l))
}
fn init(a:&[String])->Result<String,String>{
 let c=identity(a)?;let p=Path::new(&a[2]);let _l=guard(p)?;
 let mut file=OpenOptions::new().create_new(true).write(true).open(p).map_err(|_|"REGISTRY_EXISTS_HOLD")?;
 file.write_all(genesis(&c).as_bytes()).map_err(|_|"INIT_WRITE_HOLD")?;file.sync_all().map_err(|_|"INIT_SYNC_HOLD")?;
 Ok("SAPPHON367|1|registry=INITIALIZED|records=0|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw".into())
}
fn audit(a:&[String])->Result<String,String>{
 let c=identity(a)?;let p=Path::new(&a[2]);let _l=guard(p)?;
 let h=parse(&read(p,LIMIT)?)?;same(&c,&h)?;
 Ok(format!("SAPPHON367|1|audit=LOCAL_FINALITY_CHAIN_VALID|records={}|highwater={}|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",h.heads.len()-1,h.highwater.map_or("NONE".into(),|v|v.to_string())))
}
fn capture(p:&Path)->Result<String,String>{
 let _l=guard(p)?;let h=parse(&read(p,LIMIT)?)?;let cp=checkpoint(&h,h.heads.len()-1)?;
 Ok(format!("{cp}OUTSIDE_SHA256|{}",hash(cp.as_bytes())?))
}
fn compare(p:&Path,cp:&Path,pin:&str,sa:&str,sb:&str)->Result<String,String>{
 if ![pin,sa,sb].iter().all(|v|ishex(v)){return Err("PIN_FORMAT_HOLD".into())}
 let _l=guard(p)?;let anchor=read(cp,2048)?;
 if hash(&anchor)?!=pin{return Err("ORIGINAL_OUTSIDE_PIN_MISMATCH_HOLD".into())}
 let text=std::str::from_utf8(&anchor).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=2{return Err("ANCHOR_LINES_HOLD".into())}
 let n=usize::try_from(number(f(text.lines().next().ok_or("ANCHOR_EMPTY_HOLD")?,"records").ok_or("ANCHOR_RECORDS_HOLD")?)?).map_err(|_|"ANCHOR_INDEX_HOLD")?;
 let original=read(p,LIMIT)?;let h=parse(&original)?;
 if h.c.sa!=sa||h.c.sb!=sb{return Err("SIGNER_ENROLLMENT_CHANGED_HOLD".into())}
 if anchor!=checkpoint(&h,n)?.as_bytes(){return Err("HISTORICAL_FORK_OR_ROLLBACK_HOLD".into())}
 if original!=read(p,LIMIT)?||anchor!=read(cp,2048)?{return Err("READ_RACE_HOLD".into())}
 Ok(format!("SAPPHON367|1|assessment=FIXED_PIN_FINALITY_PREFIX_HOLD|pinned_records={n}|current_records={}|outside_pin=CALLER_SUPPLIED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",h.heads.len()-1))
}
fn record(a:&[String])->Result<String,String>{
 // record <registry367> <root> <enroll> <wa> <wb> <signerA> <signerB> <rust366>
 // <rust365> <history365> <anchor365> <outside365> <challenge> <min_sessions>
 // <claimA> <sigA> <pubA> <claimB> <sigB> <pubB>
 if a.len()!=22{return Err("RECORD_ARGUMENTS_HOLD".into())}
 let c=identity(a)?;let p=Path::new(&a[2]);let _l=guard(p)?;
 let before=read(p,LIMIT)?;let h=parse(&before)?;same(&c,&h)?;
 let session=number(&a[15])?;
 let ra=read(Path::new(&a[16]),2048)?;let rb=read(Path::new(&a[19]),2048)?;
 let da=hash(&ra)?;let db=hash(&rb)?;
 if !ishex(&a[14])||!ishex(&a[13])||session==0||da==db||
  h.challenges.contains(&a[14])||h.receipts.contains(&da)||h.receipts.contains(&db)||
  h.highwater.is_some_and(|v|session<=v){return Err("DUPLICATE_CHALLENGE_OR_STALE_SESSION_HOLD".into())}
 let output=Command::new(&a[9]).arg("verify").args([
  &a[11],&a[12],&a[13],&a[3],&a[4],&a[5],&a[6],&a[10],&a[14],&a[15],
  &a[16],&a[17],&a[18],&a[7],&a[19],&a[20],&a[21],&a[8]
 ]).output().map_err(|_|"NATIVE366_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("NATIVE366_SIGNATURE_OR_HISTORY_REJECTED_HOLD".into())}
 let proof=String::from_utf8(output.stdout).map_err(|_|"NATIVE366_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON366|1|assessment=TWO_SIGNED_HISTORICAL_FINALITY_RECEIPTS_HOLD|")||
 !proof.contains(&format!("|pinned_sessions={session}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|v|proof.contains(v)){
 return Err("NATIVE366_BOUNDARY_HOLD".into())}
 if before!=read(p,LIMIT)?||ra!=read(Path::new(&a[16]),2048)?||rb!=read(Path::new(&a[19]),2048)?{
 return Err("PREWRITE_SOURCE_RACE_HOLD".into())}
 let seq=u64::try_from(h.heads.len()).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?;
 let r=Record{sessions:session,challenge:a[14].clone(),checkpoint:a[13].clone(),ra:da,rb:db};
 let entry=line(seq,&r,h.heads.last().ok_or("NO_HEAD_HOLD")?)?;
 if before.len()+entry.len()>LIMIT as usize{return Err("REGISTRY_FULL_HOLD".into())}
 let mut file=OpenOptions::new().append(true).open(p).map_err(|_|"APPEND_OPEN_HOLD")?;
 file.write_all(entry.as_bytes()).map_err(|_|"APPEND_WRITE_HOLD")?;file.sync_all().map_err(|_|"APPEND_SYNC_HOLD")?;
 let after=parse(&read(p,LIMIT)?)?;
 if after.heads.len()!=h.heads.len()+1{return Err("POSTWRITE_ANCESTRY_HOLD".into())}
 Ok(format!("SAPPHON367|1|record=SIGNED_FINALITY_SESSION_RETAINED_HOLD|sequence={seq}|sessions={session}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("init"),9)=>init(a),(Some("audit"),9)=>audit(a),
 (Some("capture"),3)=>capture(Path::new(&a[2])),
 (Some("compare"),7)=>compare(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5],&a[6]),
 (Some("record"),22)=>record(a),
 _=>Err("USAGE init|audit <registry> <root> <enroll> <wa> <wb> <signerA> <signerB> | capture <registry> | compare <registry> <checkpoint> <fixed_pin> <signerA> <signerB> | record <registry> <root> <enroll> <wa> <wb> <signerA> <signerB> <rust366> <rust365> <history365> <checkpoint365> <outside365> <challenge> <sessions> <claimA> <sigA> <pubA> <claimB> <sigB> <pubB>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(x)=>println!("{x}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn identity()->Identity{Identity{root:"a".repeat(64),enroll:"b".repeat(64),wa:"c".repeat(64),wb:"d".repeat(64),sa:"e".repeat(64),sb:"f".repeat(64)}}
 fn record()->Record{Record{sessions:1,challenge:"1".repeat(64),checkpoint:"2".repeat(64),ra:"3".repeat(64),rb:"4".repeat(64)}}
 #[test]fn vector(){assert_eq!(hash(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn replay_and_prefix(){let c=identity();let base=genesis(&c);let h=parse(base.as_bytes()).unwrap();let r=record();let one=format!("{}{}",base,line(1,&r,&h.heads[0]).unwrap());let h1=parse(one.as_bytes()).unwrap();
 assert_eq!(checkpoint(&h,0).unwrap(),checkpoint(&h1,0).unwrap());
 assert!(parse(format!("{}{}",one,line(2,&r,&h1.heads[1]).unwrap()).as_bytes()).is_err());}
}