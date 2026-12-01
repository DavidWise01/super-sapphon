//! SAPPHON-359: two signed root-registry checkpoint witnesses, fixed outside pin.
//! Cryptographic identities are not independent organizations. Decision always HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(bytes:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(bytes).map_err(|_|"SHA_WRITE_HOLD")?;
 let o=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !o.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let value=String::from_utf8(o.stdout).map_err(|_|"SHA_UTF8_HOLD")?.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?.to_string();
 if !hex(&value){return Err("SHA_FORMAT_HOLD".into())}Ok(value)
}
fn read(path:&Path,limit:u64)->Result<Vec<u8>,String>{
 let m=fs::symlink_metadata(path).map_err(|_|"FILE_MISSING_HOLD")?;
 if !m.is_file()||m.file_type().is_symlink()||m.len()>limit{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut b=Vec::new();File::open(path).map_err(|_|"FILE_OPEN_HOLD")?.take(limit+1).read_to_end(&mut b).map_err(|_|"FILE_READ_HOLD")?;
 if b.len() as u64>limit{return Err("FILE_CAP_HOLD".into())}Ok(b)
}
fn field<'a>(l:&'a str,k:&str)->Option<&'a str>{l.split('|').find_map(|v|v.strip_prefix(&format!("{k}=")))}
fn decimal(s:&str)->Result<u64,String>{let n=s.parse::<u64>().map_err(|_|"NUMBER_HOLD")?;if n.to_string()!=s{return Err("NONCANONICAL_NUMBER_HOLD".into())}Ok(n)}
#[derive(Clone)]
struct Receipt{issuer:String,challenge:String,rotations:u64,anchor:String,genesis:String,freeze:String}
fn receipt(raw:&[u8])->Result<Receipt,String>{
 let text=std::str::from_utf8(raw).map_err(|_|"RECEIPT_UTF8_HOLD")?;
 if !text.ends_with('\n')||text.lines().count()!=1{return Err("RECEIPT_LINES_HOLD".into())}
 let l=text.trim_end_matches('\n');
 let issuer=field(l,"witness").ok_or("WITNESS_MISSING_HOLD")?.to_string();
 let challenge=field(l,"challenge").ok_or("CHALLENGE_MISSING_HOLD")?.to_string();
 let rotations=decimal(field(l,"rotations").ok_or("ROTATIONS_MISSING_HOLD")?)?;
 let anchor=field(l,"anchor_sha256").ok_or("ANCHOR_MISSING_HOLD")?.to_string();
 let genesis=field(l,"genesis_root").ok_or("GENESIS_MISSING_HOLD")?.to_string();
 let freeze=field(l,"freeze_sha256").ok_or("FREEZE_MISSING_HOLD")?.to_string();
 if ![&issuer,&challenge,&anchor,&genesis,&freeze].iter().all(|v|hex(v)){return Err("RECEIPT_FIELDS_HOLD".into())}
 let expected=format!("SAPPHON359WITNESS|1|witness={issuer}|challenge={challenge}|rotations={rotations}|anchor_sha256={anchor}|genesis_root={genesis}|freeze_sha256={freeze}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if text!=expected{return Err("RECEIPT_CANONICAL_HOLD".into())}
 Ok(Receipt{issuer,challenge,rotations,anchor,genesis,freeze})
}
fn signed(doc:&Path,sig:&Path,key:&Path,pin:&str)->Result<Receipt,String>{
 if !hex(pin){return Err("KEY_PIN_FORMAT_HOLD".into())}
 let kb=read(key,4096)?;if sha(&kb)?!=pin{return Err("KEY_SUBSTITUTION_HOLD".into())}
 let sb=read(sig,128)?;if sb.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into())}
 let db=read(doc,2048)?;let r=receipt(&db)?;
 if r.issuer!=pin{return Err("WITNESS_IDENTITY_HOLD".into())}
 let o=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(key)
  .arg("-rawin").arg("-in").arg(doc).arg("-sigfile").arg(sig).output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !o.status.success(){return Err("ED25519_SIGNATURE_HOLD".into())}
 if kb!=read(key,4096)?||sb!=read(sig,128)?||db!=read(doc,2048)?{return Err("EVIDENCE_CHANGED_HOLD".into())}
 Ok(r)
}
fn same_context(x:&Receipt,y:&Receipt)->Result<(),String>{
 if x.challenge!=y.challenge||x.genesis!=y.genesis||x.freeze!=y.freeze{return Err("WITNESS_CONTEXT_MISMATCH_HOLD".into())}
 if x.rotations!=y.rotations{return Err("HIGHWATER_DISAGREEMENT_HOLD".into())}
 if x.anchor!=y.anchor{return Err("SIGNED_ROOT_HISTORY_CONFLICT_HOLD".into())}
 Ok(())
}
fn verify(a:&[String])->Result<String,String>{
 // verify <registry358> <anchor358> <outside_sha256> <genesis64> <rust358> <challenge64>
 // <receiptA> <sigA> <keyA> <pinA> <receiptB> <sigB> <keyB> <pinB>
 if a.len()!=16{return Err("VERIFY_ARGUMENTS_HOLD".into())}
 let x=signed(Path::new(&a[8]),Path::new(&a[9]),Path::new(&a[10]),&a[11])?;
 let y=signed(Path::new(&a[12]),Path::new(&a[13]),Path::new(&a[14]),&a[15])?;
 if x.issuer==y.issuer{return Err("DUPLICATE_WITNESS_IDENTITY_HOLD".into())}
 same_context(&x,&y)?;
 if !hex(&a[7])||x.challenge!=a[7]||x.genesis!=a[5]{return Err("EXPECTED_CONTEXT_HOLD".into())}
 let anchor=read(Path::new(&a[3]),2048)?;
 if !hex(&a[4])||sha(&anchor)?!=a[4]||x.anchor!=a[4]{return Err("ORIGINAL_ANCHOR_PIN_CHANGED_HOLD".into())}
 let text=std::str::from_utf8(&anchor).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if text.lines().count()!=2||!text.ends_with('\n'){return Err("ANCHOR_LINES_HOLD".into())}
 let first=text.lines().next().ok_or("ANCHOR_MISSING_HOLD")?;
 let n=decimal(field(first,"rotations").ok_or("ANCHOR_ROTATIONS_HOLD")?)?;
 let freeze=field(first,"freeze_sha256").ok_or("ANCHOR_FREEZE_HOLD")?;
 let genesis=field(first,"genesis_root").ok_or("ANCHOR_GENESIS_HOLD")?;
 if n!=x.rotations||freeze!=x.freeze||genesis!=x.genesis{return Err("SIGNED_ANCHOR_CONTEXT_HOLD".into())}
 let out=Command::new(&a[6]).arg("compare").args([&a[2],&a[3],&a[4],&a[5]])
  .output().map_err(|_|"NATIVE358_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE358_REJECTED_HOLD".into())}
 let proof=String::from_utf8(out.stdout).map_err(|_|"NATIVE358_UTF8_HOLD")?;
 if proof.lines().count()!=1||!proof.starts_with("SAPPHON358|1|assessment=FIXED_PIN_ROOT_SUCCESSION_HOLD|")||
 !proof.contains(&format!("|pinned_rotations={n}|"))||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|s|proof.contains(s)){return Err("NATIVE358_BOUNDARY_HOLD".into())}
 if anchor!=read(Path::new(&a[3]),2048)?{return Err("ANCHOR_RACE_HOLD".into())}
 Ok(format!("SAPPHON359|1|assessment=TWO_SIGNED_ROOT_CHECKPOINTS_HOLD|pinned_rotations={n}|cryptographic_signers=2|outside_pin=CALLER_SUPPLIED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn compare(a:&[String])->Result<String,String>{
 // compare <receiptA> <sigA> <keyA> <pinA> <receiptB> <sigB> <keyB> <pinB>
 if a.len()!=10{return Err("COMPARE_ARGUMENTS_HOLD".into())}
 let x=signed(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),&a[5])?;
 let y=signed(Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),&a[9])?;
 if x.issuer==y.issuer{return Err("DUPLICATE_WITNESS_IDENTITY_HOLD".into())}
 same_context(&x,&y)?;
 Ok("SAPPHON359|1|comparison=SIGNED_ROOT_CHECKPOINTS_MATCH_HOLD|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw".into())
}
fn run(a:&[String])->Result<String,String>{match a.get(1).map(String::as_str){
 Some("verify")=>verify(a),Some("compare")=>compare(a),
 _=>Err("USAGE verify <registry358> <anchor358> <outside_sha256> <genesis64> <rust358> <challenge64> <receiptA> <sigA> <pubA> <pinA> <receiptB> <sigB> <pubB> <pinB> | compare <receiptA> <sigA> <pubA> <pinA> <receiptB> <sigB> <pubB> <pinB>".into())
}}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn sample()->String{format!("SAPPHON359WITNESS|1|witness={}|challenge={}|rotations=1|anchor_sha256={}|genesis_root={}|freeze_sha256={}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64))}
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn receipt_schema(){assert!(receipt(sample().as_bytes()).is_ok());assert!(receipt(sample().replace("rotations=1","rotations=01").as_bytes()).is_err());assert!(receipt(sample().replace("admission=DENY","admission=ALLOW").as_bytes()).is_err())}
 #[test]fn conflicting_claim(){let x=receipt(sample().as_bytes()).unwrap();let mut y=x.clone();y.anchor="f".repeat(64);assert!(same_context(&x,&y).is_err())}
}