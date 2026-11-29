//! SAPPHON-276 native hash-linked checkpoint negative controls.
//! SHA-256 verifies consistency, not authenticity. The optional anchor is
//! source-owned and cannot establish independent third-party custody.
use std::{env,fs::{self,File,OpenOptions},io::Write,path::{Path,PathBuf},process::Command};

const K:[u32;64]=[
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
fn sha256(msg:&[u8])->[u8;32]{
 let mut h=[0x6a09e667u32,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
 let bit_len=(msg.len() as u64).wrapping_mul(8);
 let mut padded=msg.to_vec();padded.push(0x80);
 while padded.len()%64!=56{padded.push(0);}
 padded.extend_from_slice(&bit_len.to_be_bytes());
 for chunk in padded.chunks_exact(64){
   let mut w=[0u32;64];
   for i in 0..16{w[i]=u32::from_be_bytes(chunk[i*4..i*4+4].try_into().unwrap());}
   for i in 16..64{
     let s0=w[i-15].rotate_right(7)^w[i-15].rotate_right(18)^(w[i-15]>>3);
     let s1=w[i-2].rotate_right(17)^w[i-2].rotate_right(19)^(w[i-2]>>10);
     w[i]=w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
   }
   let (mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut z)=(h[0],h[1],h[2],h[3],h[4],h[5],h[6],h[7]);
   for i in 0..64{
     let s1=e.rotate_right(6)^e.rotate_right(11)^e.rotate_right(25);
     let ch=(e&f)^(!e&g);
     let t1=z.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
     let s0=a.rotate_right(2)^a.rotate_right(13)^a.rotate_right(22);
     let maj=(a&b)^(a&c)^(b&c);
     let t2=s0.wrapping_add(maj);
     z=g;g=f;f=e;e=d.wrapping_add(t1);d=c;c=b;b=a;a=t1.wrapping_add(t2);
   }
   for (v,n) in h.iter_mut().zip([a,b,c,d,e,f,g,z]){*v=v.wrapping_add(n);}
 }
 let mut out=[0u8;32];for (i,v) in h.iter().enumerate(){out[i*4..i*4+4].copy_from_slice(&v.to_be_bytes());}out
}
fn hex(bytes:&[u8])->String{let mut s=String::new();for b in bytes{s.push_str(&format!("{b:02x}"));}s}
fn hash(bytes:&[u8])->String{hex(&sha256(bytes))}
fn check275(dir:&Path,binary:&Path)->Result<u64,String>{
 let out=Command::new(binary).arg("inspect").arg(dir).output().map_err(|e|format!("NATIVE275_PROCESS:{e}"))?;
 if !out.status.success(){return Err(format!("NATIVE275_HOLD:{}",String::from_utf8_lossy(&out.stderr).trim()));}
 let n=fs::read_to_string(dir.join("highwater")).map_err(|_|"HIGHWATER_MISSING")?;
 n.trim().parse::<u64>().map_err(|_|"HIGHWATER_INVALID".into())
}
fn sync_dir(dir:&Path)->Result<(),String>{File::open(dir).and_then(|f|f.sync_all()).map_err(|e|format!("DIR_SYNC:{e}"))}
fn atomic(dir:&Path,name:&str,data:&[u8])->Result<(),String>{
 let pending=dir.join(format!("{name}.pending"));
 let mut f=OpenOptions::new().write(true).create_new(true).open(&pending).map_err(|e|format!("PENDING_EXISTS:{e}"))?;
 f.write_all(data).and_then(|_|f.sync_all()).map_err(|e|format!("FSYNC:{e}"))?;
 fs::rename(pending,dir.join(name)).map_err(|e|format!("RENAME:{e}"))?;
 sync_dir(dir)
}
#[derive(Clone,Debug)]
struct Checkpoint{generation:u64,counter:u64,prev:String,journal:String,digest:String}
fn name(n:u64)->String{format!("gen-{n:016}.chk")}
fn parse(file:&Path)->Result<Checkpoint,String>{
 let value=fs::read_to_string(file).map_err(|_|"CHECKPOINT_MISSING")?;
 if !value.ends_with('\n'){return Err("TRUNCATED_CHECKPOINT".into());}
 let cols:Vec<_>=value.trim_end().split('|').collect();
 if cols.len()!=5{return Err("CHECKPOINT_FORMAT".into());}
 let generation=cols[0].parse::<u64>().map_err(|_|"GENERATION_INVALID")?;
 let counter=cols[1].parse::<u64>().map_err(|_|"COUNTER_INVALID")?;
 for part in [cols[2],cols[3],cols[4]]{
  if part.len()!=64||!part.bytes().all(|c|c.is_ascii_hexdigit()&&!c.is_ascii_uppercase()){return Err("HASH_FORMAT".into());}
 }
 let content=format!("{}|{}|{}|{}",cols[0],cols[1],cols[2],cols[3]);
 if hash(content.as_bytes())!=cols[4]{return Err("CHECKPOINT_SHA256_MISMATCH".into());}
 Ok(Checkpoint{generation,counter,prev:cols[2].into(),journal:cols[3].into(),digest:cols[4].into()})
}
fn read_head(dir:&Path)->Result<(u64,String),String>{
 let value=fs::read_to_string(dir.join("checkpoint-head")).map_err(|_|"HEAD_MISSING")?;
 if !value.ends_with('\n'){return Err("TRUNCATED_HEAD".into());}
 let p:Vec<_>=value.trim_end().split('|').collect();
 if p.len()!=2{return Err("HEAD_FORMAT".into());}
 let n=p[0].parse::<u64>().map_err(|_|"HEAD_GENERATION_INVALID")?;
 if p[1].len()!=64{return Err("HEAD_SHA_INVALID".into());}
 Ok((n,p[1].to_owned()))
}
fn audit(dir:&Path,binary:&Path)->Result<Checkpoint,String>{
 let counter=check275(dir,binary)?;
 let folder=dir.join("checkpoints");
 if !folder.is_dir(){return Err("CHECKPOINT_DIRECTORY_MISSING".into());}
 for entry in fs::read_dir(&folder).map_err(|_|"CHECKPOINT_DIRECTORY_UNREADABLE")?{
   let path=entry.map_err(|_|"CHECKPOINT_ENTRY_UNREADABLE")?.path();
   let n=path.file_name().unwrap().to_string_lossy();
   if n.ends_with(".pending"){return Err("INTERRUPTED_ATOMIC_REPLACEMENT".into());}
   if n.starts_with("fork-"){return Err("COMPETING_CHECKPOINT_HEAD".into());}
 }
 let (head,hash_head)=read_head(&folder)?;
 if head>1024{return Err("GENERATION_BOUND".into());}
 let mut expected_prev="0".repeat(64);
 let mut last: Option<Checkpoint> = None;
 for n in 0..=head{
   let cp=parse(&folder.join(name(n)))?;
   if cp.generation!=n{return Err("GENERATION_DISCONTINUITY".into());}
   if cp.prev!=expected_prev{return Err("CHECKPOINT_PARENT_DIGEST_MISMATCH".into());}
   if let Some(p) = last.as_ref() {
     if cp.counter<=p.counter{return Err("CHECKPOINT_COUNTER_NONADVANCING".into());}
   }
   expected_prev=cp.digest.clone();
   last=Some(cp);
 }
 for entry in fs::read_dir(&folder).map_err(|_|"CHECKPOINT_DIRECTORY_UNREADABLE")?{
   let path=entry.map_err(|_|"CHECKPOINT_ENTRY_UNREADABLE")?.path();
   let n=path.file_name().unwrap().to_string_lossy();
   if n.starts_with("gen-")&&n.ends_with(".chk"){
     let index=n[4..n.len()-4].parse::<u64>().map_err(|_|"EXTRA_GENERATION")?;
     if index>head{return Err("UNREFERENCED_NEWER_CHECKPOINT".into());}
   }
 }
 let cp=last.unwrap();
 if cp.digest!=hash_head{return Err("HEAD_CHECKPOINT_DIGEST_MISMATCH".into());}
 if cp.counter!=counter{return Err("CHECKPOINT_JOURNAL_COUNTER_MISMATCH".into());}
 let journal=fs::read(dir.join("journal.bin")).map_err(|_|"JOURNAL_MISSING")?;
 if hash(&journal)!=cp.journal{return Err("CHECKPOINT_JOURNAL_DIGEST_MISMATCH".into());}
 Ok(cp)
}
fn seal(dir:&Path,binary:&Path)->Result<String,String>{
 let counter=check275(dir,binary)?;
 let folder=dir.join("checkpoints");
 if !folder.exists(){fs::create_dir(&folder).map_err(|e|e.to_string())?;sync_dir(dir)?;}
 let (n,prev)=if folder.join("checkpoint-head").exists(){
    let cp=audit(dir,binary)?;
    (cp.generation.checked_add(1).ok_or("GENERATION_OVERFLOW")?,cp.digest)
 }else{
    if fs::read_dir(&folder).map_err(|_|"CHECKPOINT_DIRECTORY_UNREADABLE")?.next().is_some(){return Err("UNINITIALIZED_CHECKPOINT_DEBRIS".into());}
    (0,"0".repeat(64))
 };
 if n>0{return Err("CHECKPOINT_ALREADY_CURRENT_USE_SEAL_AFTER_ADVANCE".into());}
 let journal=fs::read(dir.join("journal.bin")).map_err(|_|"JOURNAL_MISSING")?;
 let content=format!("{n}|{counter}|{prev}|{}",hash(&journal));
 let record=format!("{content}|{}\n",hash(content.as_bytes()));
 atomic(&folder,&name(n),record.as_bytes())?;
 atomic(&folder,"checkpoint-head",format!("{n}|{}\n",hash(content.as_bytes())).as_bytes())?;
 Ok(format!("CHECKPOINT_{n}_SEALED_HOLD"))
}
fn advance_seal(dir:&Path,binary:&Path)->Result<String,String>{
 let counter=check275(dir,binary)?;
 let folder=dir.join("checkpoints");
 let (n,prev)=read_head(&folder)?;
 // Verify all previous checkpoint links without requiring old journal hash
 // to match the newly advanced live journal.
 for i in 0..=n{parse(&folder.join(name(i)))?;}
 let parent=parse(&folder.join(name(n)))?;
 if parent.digest!=prev{return Err("PARENT_HEAD_HASH_MISMATCH".into());}
 if counter<=parent.counter{return Err("ADVANCE_REQUIRED_BEFORE_NEXT_SEAL".into());}
 if counter!=parent.counter.checked_add(1).ok_or("COUNTER_OVERFLOW")?{return Err("COUNTER_SKIPPED_CHECKPOINT".into());}
 let generation=n.checked_add(1).ok_or("GENERATION_OVERFLOW")?;
 let journal=fs::read(dir.join("journal.bin")).map_err(|_|"JOURNAL_MISSING")?;
 let content=format!("{generation}|{counter}|{prev}|{}",hash(&journal));
 let digest=hash(content.as_bytes());
 let record=format!("{content}|{digest}\n");
 atomic(&folder,&name(generation),record.as_bytes())?;
 atomic(&folder,"checkpoint-head",format!("{generation}|{digest}\n").as_bytes())?;
 audit(dir,binary)?;
 Ok(format!("CHECKPOINT_{generation}_SEALED_HOLD"))
}
fn anchor(dir:&Path,binary:&Path,target:&Path)->Result<String,String>{
 let cp=audit(dir,binary)?;
 if target.exists(){return Err("OWNER_ANCHOR_EXISTS".into());}
 let parent=target.parent().ok_or("ANCHOR_PARENT_MISSING")?;
 fs::create_dir_all(parent).map_err(|e|e.to_string())?;
 let mut f=OpenOptions::new().write(true).create_new(true).open(target).map_err(|e|e.to_string())?;
 f.write_all(format!("{}|{}\n",cp.generation,cp.digest).as_bytes()).and_then(|_|f.sync_all()).map_err(|e|e.to_string())?;
 sync_dir(parent)?;
 Ok("SOURCE_OWNED_ANCHOR_CREATED_NO_INDEPENDENT_CUSTODY".into())
}
fn inspect_anchor(dir:&Path,binary:&Path,target:&Path)->Result<String,String>{
 let cp=audit(dir,binary)?;
 let anchor=fs::read_to_string(target).map_err(|_|"SOURCE_OWNED_ANCHOR_MISSING")?;
 if anchor!=format!("{}|{}\n",cp.generation,cp.digest){return Err("SOURCE_OWNED_ANCHOR_CONFLICT".into());}
 Ok("SOURCE_OWNED_ANCHOR_MATCH_NOT_INDEPENDENT_HOLD".into())
}
fn operate(args:&[String])->Result<String,String>{
 if args.len()<4{return Err("USAGE: <seal|seal-next|inspect|abort-pending|anchor|inspect-anchor> <state> <sapphon275-binary> [anchor-file]".into());}
 let dir=PathBuf::from(&args[2]);let binary=PathBuf::from(&args[3]);
 match args[1].as_str(){
 "seal"=>seal(&dir,&binary),
 "seal-next"=>advance_seal(&dir,&binary),
 "inspect"=>{let cp=audit(&dir,&binary)?;Ok(format!("CHECKPOINT_{}_VERIFIED_SOURCE_OWNED_HOLD",cp.generation))},
 "abort-pending"=>{
   let _=audit(&dir,&binary)?;
   let folder=dir.join("checkpoints");
   let mut f=OpenOptions::new().write(true).create_new(true).open(folder.join("checkpoint-head.pending")).map_err(|e|e.to_string())?;
   f.write_all(b"partial").and_then(|_|f.sync_all()).map_err(|e|e.to_string())?;
   std::process::abort()
 },
 "anchor"|"inspect-anchor"=>{
   if args.len()!=5{return Err("ANCHOR_FILE_REQUIRED".into());}
   let target=Path::new(&args[4]);
   if args[1]=="anchor"{anchor(&dir,&binary,target)}else{inspect_anchor(&dir,&binary,target)}
 },
 _=>Err("UNKNOWN_COMMAND".into()),
 }
}
fn main(){let args:Vec<String>=env::args().collect();match operate(&args){Ok(x)=>println!("{x}"),Err(e)=>{eprintln!("HOLD:{e}");std::process::exit(2);}}}
#[cfg(test)]
mod tests{
use super::*;
#[test]fn sha_empty(){assert_eq!(hash(b""),"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");}
#[test]fn sha_abc(){assert_eq!(hash(b"abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
#[test]fn sha_different(){assert_ne!(hash(b"one"),hash(b"two"));}
#[test]fn digest_length(){assert_eq!(hash(b"checkpoint").len(),64);}
#[test]fn generation_naming(){assert_eq!(name(11),"gen-0000000000000011.chk");}
#[test]fn reject_unknown_command(){let a=vec!["bin".into(),"wrong".into(),"a".into(),"b".into()];assert_eq!(operate(&a).unwrap_err(),"UNKNOWN_COMMAND");}
}
