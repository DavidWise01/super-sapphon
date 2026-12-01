//! SAPPHON-363 — root-signed custodian revocation registry, no admission or recovery.
//! Append-only FORMAT is NOT independently immutable storage. All results HOLD.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const CAP:u64=8*1024*1024;
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|x|x.is_ascii_hexdigit()&&!x.is_ascii_uppercase())}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(bytes).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let s=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let value=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(value){return Err("SHA_FORMAT_HOLD".into())}Ok(value.into())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"EVIDENCE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>cap{return Err("EVIDENCE_FILE_TYPE_HOLD".into())}
 let mut b=Vec::new();File::open(p).map_err(|_|"EVIDENCE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut b).map_err(|_|"EVIDENCE_READ_HOLD")?;
 if b.len() as u64>cap{return Err("EVIDENCE_CAP_HOLD".into())}Ok(b)
}
fn f<'a>(l:&'a str,k:&str)->Option<&'a str>{l.split('|').find_map(|p|p.strip_prefix(&format!("{k}=")))}
fn count(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"INTEGER_FORMAT_HOLD")?;if s!=n.to_string(){return Err("NONCANONICAL_INTEGER_HOLD".into())}Ok(n)}
struct Context{root:String,enrollment:String,a:String,b:String}
fn context(a:&[String])->Result<Context,String>{
 let c=Context{root:a[3].clone(),enrollment:a[4].clone(),a:a[5].clone(),b:a[6].clone()};
 if ![&c.root,&c.enrollment,&c.a,&c.b].iter().all(|x|hex(x))||c.root==c.a||c.root==c.b||c.a==c.b{return Err("ENROLLMENT_CONTEXT_HOLD".into())}Ok(c)
}
fn header(c:&Context)->String{
 format!("SAPPHON363REGISTRY|1|root={}|enrollment_sha256={}|custodian_a={}|custodian_b={}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n",c.root,c.enrollment,c.a,c.b)
}
struct Revoke{custodian:String,challenge:String,epoch:u64}
fn revocation(raw:&[u8],c:&Context)->Result<Revoke,String>{
 let t=std::str::from_utf8(raw).map_err(|_|"REVOCATION_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=1{return Err("REVOCATION_LINES_HOLD".into())}
 let l=t.trim_end_matches('\n');
 let custodian=f(l,"custodian").ok_or("CUSTODIAN_MISSING_HOLD")?.to_string();
 let challenge=f(l,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.to_string();
 let epoch=count(f(l,"epoch").ok_or("EPOCH_MISSING_HOLD")?)?;
 if !hex(&challenge)||(custodian!=c.a&&custodian!=c.b)||epoch==0{return Err("REVOCATION_FIELDS_HOLD".into())}
 let expected=format!("SAPPHON362REVOKE|1|root={}|custodian={custodian}|enrollment_sha256={}|challenge={challenge}|epoch={epoch}|reason=KEY_RETIRED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",c.root,c.enrollment);
 if t!=expected{return Err("REVOCATION_CONTEXT_HOLD".into())}
 Ok(Revoke{custodian,challenge,epoch})
}
fn row(seq:u64,victim:&str,challenge:&str,document:&str,previous:&str)->Result<String,String>{
 let body=format!("SAPPHON363|1|sequence={seq}|custodian={victim}|challenge={challenge}|revocation_sha256={document}|previous={previous}|old_status=REVOKED|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
 Ok(format!("{body}|sha256={}\n",sha(body.as_bytes())?))
}
struct History{c:Context,heads:Vec<String>,revoked:HashSet<String>,challenges:HashSet<String>,documents:HashSet<String>}
fn parse(bytes:&[u8])->Result<History,String>{
 let text=std::str::from_utf8(bytes).map_err(|_|"REGISTRY_UTF8_HOLD")?;
 if !text.ends_with('\n'){return Err("REGISTRY_TRUNCATION_HOLD".into())}
 let mut lines=text.lines();let first=lines.next().ok_or("REGISTRY_EMPTY_HOLD")?;
 let c=Context{root:f(first,"root").ok_or("ROOT_MISSING_HOLD")?.to_string(),
 enrollment:f(first,"enrollment_sha256").ok_or("ENROLLMENT_MISSING_HOLD")?.to_string(),
 a:f(first,"custodian_a").ok_or("A_MISSING_HOLD")?.to_string(),
 b:f(first,"custodian_b").ok_or("B_MISSING_HOLD")?.to_string()};
 if ![&c.root,&c.enrollment,&c.a,&c.b].iter().all(|x|hex(x))||c.root==c.a||c.root==c.b||c.a==c.b||
 first!=header(&c).trim_end(){return Err("REGISTRY_GENESIS_HOLD".into())}
 let mut previous=sha(header(&c).as_bytes())?;
 let mut heads=vec![previous.clone()];let mut revoked=HashSet::new();let mut challenges=HashSet::new();let mut documents=HashSet::new();
 for(i,line) in lines.enumerate(){
  let seq=u64::try_from(i).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let victim=f(line,"custodian").ok_or("CUSTODIAN_MISSING_HOLD")?;
  let challenge=f(line,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?;
  let document=f(line,"revocation_sha256").ok_or("DOCUMENT_MISSING_HOLD")?;
  if (victim!=c.a&&victim!=c.b)||!hex(challenge)||!hex(document)||
    !revoked.insert(victim.to_string())||!challenges.insert(challenge.to_string())||
    !documents.insert(document.to_string()){return Err("RETIRED_REUSE_OR_REPLAY_HOLD".into())}
  if format!("{line}\n")!=row(seq,victim,challenge,document,&previous)?{return Err("REVOCATION_CHAIN_HOLD".into())}
  previous=f(line,"sha256").ok_or("HASH_MISSING_HOLD")?.to_string();
  heads.push(previous.clone());
 }
 Ok(History{c,heads,revoked,challenges,documents})
}
fn ensure_context(h:&History,c:&Context)->Result<(),String>{
 if h.c.root!=c.root||h.c.enrollment!=c.enrollment||h.c.a!=c.a||h.c.b!=c.b{return Err("ENROLLMENT_REPLACEMENT_HOLD".into())}Ok(())
}
fn checkpoint(h:&History,n:usize)->Result<String,String>{
 let head=h.heads.get(n).ok_or("CHECKPOINT_OUTSIDE_HISTORY_HOLD")?;
 let body=format!("SAPPHON363ANCHOR|1|revocations={n}|head={head}|root={}|enrollment_sha256={}|custodian_a={}|custodian_b={}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",h.c.root,h.c.enrollment,h.c.a,h.c.b);
 Ok(format!("{body}ANCHOR_SHA256|{}\n",sha(body.as_bytes())?))
}
struct Lock(PathBuf);
impl Drop for Lock{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn lock(p:&Path)->Result<Lock,String>{
 let path=PathBuf::from(format!("{}.lock",p.display()));
 let mut file=OpenOptions::new().write(true).create_new(true).open(&path).map_err(|_|"REGISTRY_LOCKED_HOLD")?;
 file.write_all(b"SAPPHON363_LOCK\n").map_err(|_|"LOCK_WRITE_HOLD")?;
 file.sync_all().map_err(|_|"LOCK_SYNC_HOLD")?;Ok(Lock(path))
}
fn init(a:&[String])->Result<String,String>{
 let c=context(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 let mut f=OpenOptions::new().create_new(true).write(true).open(p).map_err(|_|"REGISTRY_EXISTS_HOLD")?;
 f.write_all(header(&c).as_bytes()).map_err(|_|"INIT_WRITE_HOLD")?;f.sync_all().map_err(|_|"INIT_SYNC_HOLD")?;
 Ok("SAPPHON363|1|registry=INITIALIZED|revocations=0|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw".into())
}
fn audit(a:&[String])->Result<String,String>{
 let c=context(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;let h=parse(&read(p,CAP)?)?;
 ensure_context(&h,&c)?;
 Ok(format!("SAPPHON363|1|audit=SOURCE_OWNED_REVOCATION_CHAIN_VALID|revocations={}|head={}|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",h.heads.len()-1,h.heads.last().ok_or("NO_HEAD_HOLD")?))
}
fn status(a:&[String])->Result<String,String>{
 let c=context(a)?;let victim=&a[7];if victim!=&c.a&&victim!=&c.b{return Err("UNKNOWN_CUSTODIAN_HOLD".into())}
 let p=Path::new(&a[2]);let _l=lock(p)?;let h=parse(&read(p,CAP)?)?;ensure_context(&h,&c)?;
 let result=if h.revoked.contains(victim){"REVOKED"}else{"NOT_OBSERVED_NOT_PROVEN_ACTIVE"};
 Ok(format!("SAPPHON363|1|status={result}|revocations={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",h.heads.len()-1))
}
fn signed(doc:&Path,sig:&Path,key:&Path,pin:&str)->Result<Vec<u8>,String>{
 let kb=read(key,4096)?;if sha(&kb)?!=pin{return Err("ROOT_PUBLIC_KEY_SUBSTITUTED_HOLD".into())}
 let sb=read(sig,128)?;if sb.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into())}
 let document=read(doc,2048)?;
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key)
 .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig)
 .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("ROOT_SIGNATURE_INVALID_HOLD".into())}
 if kb!=read(key,4096)?||sb!=read(sig,128)?||document!=read(doc,2048)?{return Err("SIGNED_FILE_CHANGED_HOLD".into())}
 Ok(document)
}
fn append(a:&[String])->Result<String,String>{
 // append <registry> <rootpin> <enrollpin> <custA> <custB> <revdoc> <sig> <rootpub>
 if a.len()!=10{return Err("APPEND_ARGUMENTS_HOLD".into())}
 let c=context(a)?;let p=Path::new(&a[2]);let _l=lock(p)?;
 let original=read(p,CAP)?;let h=parse(&original)?;ensure_context(&h,&c)?;
 let bytes=signed(Path::new(&a[7]),Path::new(&a[8]),Path::new(&a[9]),&c.root)?;
 let r=revocation(&bytes,&c)?;
 let next=u64::try_from(h.heads.len()).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?;
 let digest=sha(&bytes)?;
 if r.epoch!=next||h.revoked.contains(&r.custodian)||h.challenges.contains(&r.challenge)||h.documents.contains(&digest){
  return Err("RETIRED_CUSTODIAN_OR_STALE_EPOCH_HOLD".into())}
 let row=row(next,&r.custodian,&r.challenge,&digest,h.heads.last().ok_or("MISSING_HISTORY_HEAD_HOLD")?)?;
 if original.len()+row.len()>CAP as usize{return Err("REGISTRY_CAPACITY_HOLD".into())}
 if original!=read(p,CAP)?||bytes!=read(Path::new(&a[7]),2048)?{return Err("PREWRITE_SOURCE_CHANGED_HOLD".into())}
 let mut f=OpenOptions::new().append(true).open(p).map_err(|_|"APPEND_OPEN_HOLD")?;
 f.write_all(row.as_bytes()).map_err(|_|"APPEND_WRITE_HOLD")?;f.sync_all().map_err(|_|"APPEND_SYNC_HOLD")?;
 let updated=parse(&read(p,CAP)?)?;
 if updated.heads.len()!=h.heads.len()+1||!updated.revoked.contains(&r.custodian){return Err("POSTWRITE_INVALID_HOLD".into())}
 Ok(format!("SAPPHON363|1|revocation=ROOT_SIGNED_RECORDED_HOLD|epoch={next}|custodian={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",r.custodian))
}
fn capture(p:&Path)->Result<String,String>{
 let _l=lock(p)?;let h=parse(&read(p,CAP)?)?;
 let cp=checkpoint(&h,h.heads.len()-1)?;
 Ok(format!("{cp}OUTSIDE_SHA256|{}",sha(cp.as_bytes())?))
}
fn compare(p:&Path,cp:&Path,pin:&str,root:&str,enroll:&str)->Result<String,String>{
 if ![pin,root,enroll].iter().all(|s|hex(s)){return Err("PIN_FORMAT_HOLD".into())}
 let _l=lock(p)?;let checkpoint_bytes=read(cp,2048)?;
 if sha(&checkpoint_bytes)?!=pin{return Err("OUTSIDE_PIN_SUBSTITUTED_HOLD".into())}
 let t=std::str::from_utf8(&checkpoint_bytes).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("ANCHOR_LINES_HOLD".into())}
 let n=usize::try_from(count(f(t.lines().next().ok_or("ANCHOR_EMPTY_HOLD")?,"revocations").ok_or("ANCHOR_EPOCH_HOLD")?)?).map_err(|_|"ANCHOR_EPOCH_OVERFLOW_HOLD")?;
 let original=read(p,CAP)?;let h=parse(&original)?;
 if h.c.root!=root||h.c.enrollment!=enroll{return Err("ENROLLMENT_OR_ROOT_PIN_CHANGED_HOLD".into())}
 if checkpoint_bytes!=checkpoint(&h,n)?.as_bytes(){return Err("FIXED_PIN_REVOCATION_ROLLBACK_OR_FORK_HOLD".into())}
 if original!=read(p,CAP)?||checkpoint_bytes!=read(cp,2048)?{return Err("COMPARE_RACE_HOLD".into())}
 Ok(format!("SAPPHON363|1|comparison=FIXED_PIN_REVOCATION_PREFIX_HOLD|pinned_revocations={n}|current_revocations={}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",h.heads.len()-1))
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("init"),7)=>init(a),
 (Some("audit"),7)=>audit(a),
 (Some("status"),8)=>status(a),
 (Some("append"),10)=>append(a),
 (Some("capture"),3)=>capture(Path::new(&a[2])),
 (Some("compare"),7)=>compare(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5],&a[6]),
 _=>Err("USAGE init|audit <registry> <rootpin> <enrollmentpin> <custodianA> <custodianB> | status <registry> <rootpin> <enrollmentpin> <custodianA> <custodianB> <target> | append <registry> <rootpin> <enrollmentpin> <custodianA> <custodianB> <revocation362> <signature> <rootpub> | capture <registry> | compare <registry> <checkpoint> <outside_sha256> <rootpin> <enrollmentpin>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn c()->Context{Context{root:"a".repeat(64),enrollment:"b".repeat(64),a:"c".repeat(64),b:"d".repeat(64)}}
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn replay_and_revocation(){let c=c();let b=header(&c);let h=parse(b.as_bytes()).unwrap();
 let one=format!("{}{}",b,row(1,&c.a,&"e".repeat(64),&"f".repeat(64),&h.heads[0]).unwrap());
 let p=parse(one.as_bytes()).unwrap();assert!(p.revoked.contains(&c.a));
 let two=format!("{}{}",one,row(2,&c.a,&"1".repeat(64),&"2".repeat(64),&p.heads[1]).unwrap());
 assert!(parse(two.as_bytes()).is_err());}
 #[test]fn frozen_prefix(){let c=c();let b=header(&c);let h=parse(b.as_bytes()).unwrap();
 let one=format!("{}{}",b,row(1,&c.a,&"e".repeat(64),&"f".repeat(64),&h.heads[0]).unwrap());
 assert_eq!(checkpoint(&h,0).unwrap(),checkpoint(&parse(one.as_bytes()).unwrap(),0).unwrap());}
}