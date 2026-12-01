//! SAPPHON-358: persistent source-owned trust-root succession and externally pinned historical prefix.
//! Native SAPPHON-357 must qualify a dual-signed rotation prior to mutation. All decisions HOLD.
use std::{collections::HashSet,env,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},process::{Command,Stdio,exit}};
const LIMIT:u64=8*1024*1024;
const ZERO:&str="0000000000000000000000000000000000000000000000000000000000000000";
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|x|x.is_ascii_hexdigit()&&!x.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let text=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let digest=text.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !hex(digest){return Err("SHA_FORMAT_HOLD".into())}Ok(digest.to_owned())
}
fn read(path:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>max{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut out=Vec::new();File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(max+1).read_to_end(&mut out).map_err(|_|"FILE_READ_HOLD")?;
 if out.len() as u64>max{return Err("FILE_CAP_HOLD".into())}Ok(out)
}
fn field<'a>(line:&'a str,key:&str)->Option<&'a str>{line.split('|').find_map(|f|f.strip_prefix(&format!("{key}=")))}
fn number(s:&str)->Result<u64,String>{
 let n=s.parse::<u64>().map_err(|_|"NONCANONICAL_NUMBER_HOLD")?;
 if n.to_string()!=s{return Err("NONCANONICAL_NUMBER_HOLD".into())}Ok(n)
}
fn header(freeze:&str,root:&str)->String{
 format!("SAPPHON358REGISTRY|1|freeze_sha256={freeze}|genesis_root={root}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n")
}
fn entry(seq:u64,old:&str,new:&str,rot:&str,predecessor:&str,previous:&str,freeze:&str)->Result<String,String>{
 let body=format!("SAPPHON358|1|sequence={seq}|old_root={old}|new_root={new}|rotation_sha256={rot}|predecessor_rotation_sha256={predecessor}|previous={previous}|freeze_sha256={freeze}|old_status=REVOKED_FOR_SUCCESSOR|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw");
 Ok(format!("{body}|sha256={}\n",sha(body.as_bytes())?))
}
struct History{root:String,freeze:String,heads:Vec<String>,actives:Vec<String>,rotations:Vec<String>,seen:HashSet<String>}
fn parse(data:&[u8])->Result<History,String>{
 let text=std::str::from_utf8(data).map_err(|_|"REGISTRY_UTF8_HOLD")?;
 if !text.ends_with('\n'){return Err("REGISTRY_TRUNCATION_HOLD".into())}
 let mut lines=text.lines();
 let initial=lines.next().ok_or("REGISTRY_EMPTY_HOLD")?;
 let freeze=field(initial,"freeze_sha256").ok_or("FREEZE_MISSING_HOLD")?.to_string();
 let root=field(initial,"genesis_root").ok_or("ROOT_MISSING_HOLD")?.to_string();
 if !hex(&freeze)||!hex(&root)||initial!=header(&freeze,&root).trim_end(){return Err("REGISTRY_GENESIS_HOLD".into())}
 let mut head=sha(header(&freeze,&root).as_bytes())?;
 let mut active=root.clone();let mut heads=vec![head.clone()];let mut actives=vec![root.clone()];let mut rotations=vec![ZERO.to_string()];
 let mut seen=HashSet::new();seen.insert(root.clone());
 let mut seen_rotations=HashSet::new();
 for (index,line) in lines.enumerate(){
  let seq=u64::try_from(index).map_err(|_|"SEQUENCE_OVERFLOW_HOLD")?.checked_add(1).ok_or("SEQUENCE_OVERFLOW_HOLD")?;
  let old=field(line,"old_root").ok_or("OLD_ROOT_MISSING_HOLD")?;
  let new=field(line,"new_root").ok_or("NEW_ROOT_MISSING_HOLD")?;
  let rotation=field(line,"rotation_sha256").ok_or("ROTATION_MISSING_HOLD")?;
  let predecessor=field(line,"predecessor_rotation_sha256").ok_or("PREDECESSOR_MISSING_HOLD")?;
  if ![old,new,rotation,predecessor].iter().all(|v|hex(v))||old!=active||seen.contains(new)||
    !seen_rotations.insert(rotation.to_string())||predecessor!=rotations.last().ok_or("PREDECESSOR_STATE_HOLD")?{
   return Err("REVOKED_OR_DUPLICATE_ROOT_HOLD".into())}
  if format!("{line}\n")!=entry(seq,old,new,rotation,predecessor,&head,&freeze)?{
   return Err("REGISTRY_CHAIN_HOLD".into())}
  head=field(line,"sha256").ok_or("ENTRY_SHA_MISSING_HOLD")?.to_string();
  active=new.to_string();seen.insert(active.clone());rotations.push(rotation.to_string());
  heads.push(head.clone());actives.push(active.clone());
 }
 Ok(History{root,freeze,heads,actives,rotations,seen})
}
fn checkpoint(h:&History,n:usize)->Result<String,String>{
 let head=h.heads.get(n).ok_or("CHECKPOINT_OUT_OF_RANGE_HOLD")?;
 let active=h.actives.get(n).ok_or("CHECKPOINT_ACTIVE_MISSING_HOLD")?;
 let rotation=h.rotations.get(n).ok_or("CHECKPOINT_ROTATION_MISSING_HOLD")?;
 let body=format!("SAPPHON358ANCHOR|1|rotations={n}|head={head}|active_root={active}|last_rotation_sha256={rotation}|genesis_root={}|freeze_sha256={}|custody=CALLER_RETAINED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n",h.root,h.freeze);
 Ok(format!("{body}ANCHOR_SHA256|{}\n",sha(body.as_bytes())?))
}
struct Lock(PathBuf);
impl Drop for Lock{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn lock(p:&Path)->Result<Lock,String>{
 let l=PathBuf::from(format!("{}.lock",p.display()));
 let mut f=OpenOptions::new().create_new(true).write(true).open(&l).map_err(|_|"REGISTRY_LOCKED_HOLD")?;
 f.write_all(b"SAPPHON358_LOCK\n").map_err(|_|"LOCK_WRITE_HOLD")?;
 f.sync_all().map_err(|_|"LOCK_SYNC_HOLD")?;Ok(Lock(l))
}
fn init(path:&Path,freeze:&str,genesis:&str)->Result<String,String>{
 if !hex(freeze)||!hex(genesis){return Err("GENESIS_FIELDS_HOLD".into())}
 let _l=lock(path)?;
 let mut file=OpenOptions::new().create_new(true).write(true).open(path).map_err(|_|"REGISTRY_EXISTS_HOLD")?;
 file.write_all(header(freeze,genesis).as_bytes()).map_err(|_|"INIT_WRITE_HOLD")?;
 file.sync_all().map_err(|_|"INIT_SYNC_HOLD")?;
 Ok("SAPPHON358|1|registry=INITIALIZED|rotations=0|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw".into())
}
fn audit(path:&Path,freeze:&str,genesis:&str)->Result<String,String>{
 let _l=lock(path)?;let h=parse(&read(path,LIMIT)?)?;
 if h.freeze!=freeze||h.root!=genesis{return Err("REGISTRY_IDENTITY_HOLD".into())}
 let n=h.heads.len()-1;
 Ok(format!("SAPPHON358|1|audit=LOCAL_SUCCESSION_CHAIN_VALID|rotations={n}|active_root={}|head={}|independent_witnesses=0|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw",h.actives[n],h.heads[n]))
}
fn capture(path:&Path)->Result<String,String>{
 let _l=lock(path)?;let h=parse(&read(path,LIMIT)?)?;let n=h.heads.len()-1;let receipt=checkpoint(&h,n)?;
 Ok(format!("{receipt}OUTSIDE_SHA256|{}",sha(receipt.as_bytes())?))
}
fn compare(path:&Path,pinfile:&Path,outside:&str,expected_genesis:&str)->Result<String,String>{
 if !hex(outside)||!hex(expected_genesis){return Err("PIN_FORMAT_HOLD".into())}
 let _l=lock(path)?;let receipt=read(pinfile,2048)?;
 if sha(&receipt)?!=outside{return Err("OUTSIDE_CHECKPOINT_REPLACED_HOLD".into())}
 let t=std::str::from_utf8(&receipt).map_err(|_|"CHECKPOINT_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("CHECKPOINT_LINES_HOLD".into())}
 let s=field(t.lines().next().ok_or("CHECKPOINT_EMPTY_HOLD")?,"rotations").ok_or("CHECKPOINT_EPOCH_HOLD")?;
 let n=usize::try_from(number(s)?).map_err(|_|"CHECKPOINT_INDEX_HOLD")?;
 let data=read(path,LIMIT)?;let h=parse(&data)?;
 if h.root!=expected_genesis{return Err("ORIGINAL_ROOT_SUBSTITUTED_HOLD".into())}
 if receipt!=checkpoint(&h,n)?.as_bytes(){return Err("PINNED_SUCCESSION_ROLLBACK_OR_FORK_HOLD".into())}
 if receipt!=read(pinfile,2048)?||data!=read(path,LIMIT)?{return Err("CHECKPOINT_RACE_HOLD".into())}
 Ok(format!("SAPPHON358|1|assessment=FIXED_PIN_ROOT_SUCCESSION_HOLD|pinned_rotations={n}|current_rotations={}|original_root=PIN_MATCH|outside_pin=CALLER_SUPPLIED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",h.heads.len()-1))
}
fn append(a:&[String])->Result<String,String>{
 // append <registry> <freeze> <genesis> <rust357> <rotation> <old_sig> <new_sig>
 // <old_pub> <old_pin> <new_pub> <new_pin> <expected_rotation_sha256>
 // <challenge> <epoch> <predecessor_sha256> <delegation356> <retrieval356>
 if a.len()!=19{return Err("APPEND_ARGUMENTS_HOLD".into())}
 let path=Path::new(&a[2]);let _l=lock(path)?;
 let before=read(path,LIMIT)?;let h=parse(&before)?;
 if h.freeze!=a[3]||h.root!=a[4]{return Err("GENESIS_CONTEXT_HOLD".into())}
 let n=h.heads.len();
 let expected_epoch=u64::try_from(n).map_err(|_|"EPOCH_OVERFLOW_HOLD")?;
 if a[15]!=expected_epoch.to_string()||h.actives[n-1]!=a[10]||h.seen.contains(&a[12])||
  h.rotations[n-1]!=a[16]{return Err("RETIRED_ROOT_OR_PREDECESSOR_HOLD".into())}
 let raw=read(Path::new(&a[6]),2048)?;
 if sha(&raw)?!=a[13]{return Err("ROTATION_HASH_MISMATCH_HOLD".into())}
 let output=Command::new(&a[5]).arg("verify").args(&a[6..19]).output().map_err(|_|"NATIVE357_UNAVAILABLE_HOLD")?;
 if !output.status.success(){return Err("NATIVE357_REJECTED_HOLD".into())}
 let proof=String::from_utf8(output.stdout).map_err(|_|"NATIVE357_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON357|1|comparison=DUAL_SIGNED_ROOT_SUCCESSION_HOLD|")||
 !proof.contains(&format!("|epoch={expected_epoch}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|p|proof.contains(p)){return Err("NATIVE357_BOUNDARY_HOLD".into())}
 if before!=read(path,LIMIT)?||raw!=read(Path::new(&a[6]),2048)?{return Err("PREWRITE_RACE_HOLD".into())}
 let row=entry(expected_epoch,&a[10],&a[12],&a[13],&a[16],&h.heads[n-1],&h.freeze)?;
 if before.len()+row.len()>LIMIT as usize{return Err("REGISTRY_FULL_HOLD".into())}
 let mut file=OpenOptions::new().append(true).open(path).map_err(|_|"APPEND_OPEN_HOLD")?;
 file.write_all(row.as_bytes()).map_err(|_|"APPEND_WRITE_HOLD")?;
 file.sync_all().map_err(|_|"APPEND_SYNC_HOLD")?;
 let after=parse(&read(path,LIMIT)?)?;
 if after.heads.len()!=n+1||after.actives[n]!=a[12]{return Err("POSTWRITE_CHAIN_HOLD".into())}
 Ok(format!("SAPPHON358|1|rotation=SOURCE_OWNED_RECORDED|rotations={expected_epoch}|active_root={}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw",a[12]))
}
fn run(a:&[String])->Result<String,String>{match(a.get(1).map(String::as_str),a.len()){
 (Some("init"),5)=>init(Path::new(&a[2]),&a[3],&a[4]),
 (Some("audit"),5)=>audit(Path::new(&a[2]),&a[3],&a[4]),
 (Some("capture"),3)=>capture(Path::new(&a[2])),
 (Some("compare"),6)=>compare(Path::new(&a[2]),Path::new(&a[3]),&a[4],&a[5]),
 (Some("append"),19)=>append(a),
 _=>Err("USAGE init|audit <registry> <freeze64> <genesis_root64> | capture <registry> | compare <registry> <checkpoint> <outside_sha256> <original_root64> | append <registry> <freeze64> <genesis_root64> <rust357> <rotation> <old_sig> <new_sig> <old_pub> <old_pin> <new_pub> <new_pin> <rotation_sha256> <challenge> <epoch> <predecessor_sha256> <delegation356> <retrieval356>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn genesis_and_replay(){let f="a".repeat(64);let g="b".repeat(64);let newer="c".repeat(64);let b=header(&f,&g);let h=parse(b.as_bytes()).unwrap();assert_eq!(h.heads.len(),1);let one=format!("{}{}",b,entry(1,&g,&newer,&"d".repeat(64),ZERO,&h.heads[0],&f).unwrap());let parsed=parse(one.as_bytes()).unwrap();assert_eq!(parsed.actives[1],newer);let two=format!("{}{}",one,entry(2,&newer,&g,&"e".repeat(64),&"d".repeat(64),&parsed.heads[1],&f).unwrap());assert!(parse(two.as_bytes()).is_err());}
 #[test]fn checkpoint_preserves_prefix(){let f="a".repeat(64);let g="b".repeat(64);let b=header(&f,&g);let h=parse(b.as_bytes()).unwrap();let one=format!("{}{}",b,entry(1,&g,&"c".repeat(64),&"d".repeat(64),ZERO,&h.heads[0],&f).unwrap());let extended=parse(one.as_bytes()).unwrap();assert_eq!(checkpoint(&h,0).unwrap(),checkpoint(&extended,0).unwrap());}
}