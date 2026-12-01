//! SAPPHON-352: two separately signed witness checkpoint receipts.
//! Distinct keys != independently controlled custodians. All decisions HOLD.
use std::{env,fs::{self,File},io::{Read,Write},path::Path,process::{Command,Stdio,exit}};
fn h64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn sha(b:&[u8])->Result<String,String>{
 let mut p=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|_|"SHA_UNAVAILABLE_HOLD")?;
 p.stdin.take().ok_or("SHA_STDIN_HOLD")?.write_all(b).map_err(|_|"SHA_WRITE_HOLD")?;
 let out=p.wait_with_output().map_err(|_|"SHA_WAIT_HOLD")?;
 if !out.status.success(){return Err("SHA_FAILURE_HOLD".into())}
 let s=String::from_utf8(out.stdout).map_err(|_|"SHA_UTF8_HOLD")?;
 let h=s.split_whitespace().next().ok_or("SHA_EMPTY_HOLD")?;
 if !h64(h){return Err("SHA_FORMAT_HOLD".into())}Ok(h.to_owned())
}
fn read(p:&Path,cap:u64)->Result<Vec<u8>,String>{
 let meta=fs::symlink_metadata(p).map_err(|_|"FILE_MISSING_HOLD")?;
 if !meta.is_file()||meta.file_type().is_symlink()||meta.len()>cap{return Err("FILE_TYPE_SIZE_HOLD".into())}
 let mut bytes=Vec::new();
 File::open(p).map_err(|_|"FILE_OPEN_HOLD")?.take(cap+1).read_to_end(&mut bytes).map_err(|_|"FILE_READ_HOLD")?;
 if bytes.len() as u64>cap{return Err("FILE_CAP_HOLD".into())}Ok(bytes)
}
fn field<'a>(s:&'a str,k:&str)->Option<&'a str>{s.split('|').find_map(|x|x.strip_prefix(&format!("{k}=")))}
#[derive(Clone)]
struct Witness{issuer:String,challenge:String,rotations:u64,anchor:String,freeze:String,genesis:String}
fn parse_receipt(raw:&[u8])->Result<Witness,String>{
 let t=std::str::from_utf8(raw).map_err(|_|"WITNESS_UTF8_HOLD")?;
 if t.lines().count()!=1||!t.ends_with('\n'){return Err("WITNESS_LINES_HOLD".into())}
 let l=t.trim_end_matches('\n');
 let issuer=field(l,"witness").ok_or("WITNESS_ISSUER_HOLD")?.to_owned();
 let challenge=field(l,"challenge").ok_or("WITNESS_CHALLENGE_HOLD")?.to_owned();
 let n=field(l,"rotations").ok_or("WITNESS_INDEX_HOLD")?;
 let rotations=n.parse::<u64>().map_err(|_|"WITNESS_INDEX_FORMAT_HOLD")?;
 let anchor=field(l,"anchor_sha256").ok_or("WITNESS_ANCHOR_HOLD")?.to_owned();
 let freeze=field(l,"freeze_sha256").ok_or("WITNESS_FREEZE_HOLD")?.to_owned();
 let genesis=field(l,"genesis_custodian").ok_or("WITNESS_GENESIS_HOLD")?.to_owned();
 if ![&issuer,&challenge,&anchor,&freeze,&genesis].iter().all(|s|h64(s))||n!=rotations.to_string(){return Err("WITNESS_FIELDS_HOLD".into())}
 let expect=format!("SAPPHON352WITNESS|1|witness={issuer}|challenge={challenge}|rotations={rotations}|anchor_sha256={anchor}|freeze_sha256={freeze}|genesis_custodian={genesis}|custody=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n");
 if t!=expect{return Err("WITNESS_CANONICAL_HOLD".into())}
 Ok(Witness{issuer,challenge,rotations,anchor,freeze,genesis})
}
fn signed(path:&Path,sig:&Path,pubkey:&Path,pin:&str)->Result<Witness,String>{
 if !h64(pin){return Err("KEY_PIN_INVALID_HOLD".into())}
 let kb=read(pubkey,4096)?;
 if sha(&kb)?!=pin{return Err("KEY_SUBSTITUTION_HOLD".into())}
 let sb=read(sig,128)?;
 if sb.len()!=64{return Err("SIGNATURE_LENGTH_HOLD".into())}
 let wb=read(path,2048)?;let w=parse_receipt(&wb)?;
 if w.issuer!=pin{return Err("ISSUER_KEY_MISMATCH_HOLD".into())}
 let out=Command::new("openssl").args(["pkeyutl","-verify","-pubin","-inkey"]).arg(pubkey)
  .arg("-rawin").arg("-in").arg(path).arg("-sigfile").arg(sig)
  .output().map_err(|_|"OPENSSL_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("WITNESS_SIGNATURE_INVALID_HOLD".into())}
 if wb!=read(path,2048)?||kb!=read(pubkey,4096)?||sb!=read(sig,128)?{return Err("WITNESS_RACE_HOLD".into())}
 Ok(w)
}
fn anchor(raw:&[u8])->Result<(u64,String,String),String>{
 let t=std::str::from_utf8(raw).map_err(|_|"ANCHOR_UTF8_HOLD")?;
 if !t.ends_with('\n')||t.lines().count()!=2{return Err("ANCHOR_LINES_HOLD".into())}
 let line=t.lines().next().ok_or("ANCHOR_EMPTY_HOLD")?;
 let n=field(line,"rotations").ok_or("ANCHOR_ROTATIONS_HOLD")?;
 let rotations=n.parse::<u64>().map_err(|_|"ANCHOR_ROTATIONS_FORMAT_HOLD")?;
 let freeze=field(line,"freeze_sha256").ok_or("ANCHOR_FREEZE_HOLD")?.to_string();
 let genesis=field(line,"genesis_custodian").ok_or("ANCHOR_GENESIS_HOLD")?.to_string();
 if n!=rotations.to_string()||!h64(&freeze)||!h64(&genesis){return Err("ANCHOR_FIELDS_HOLD".into())}
 Ok((rotations,freeze,genesis))
}
fn run_verify(a:&[String])->Result<String,String>{
 // verify <registry350> <anchor351> <revoked64> <rust351> <witnessA> <sigA> <keyA> <pinA> <witnessB> <sigB> <keyB> <pinB> <expected_challenge64>
 if a.len()!=15{return Err("VERIFY_ARGS_HOLD".into())}
 let wa=signed(Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),&a[9])?;
 let wb=signed(Path::new(&a[10]),Path::new(&a[11]),Path::new(&a[12]),&a[13])?;
 if !h64(&a[14])||wa.challenge!=a[14]||wb.challenge!=a[14]{return Err("CHALLENGE_IDENTITY_HOLD".into())}
 if wa.issuer==wb.issuer{return Err("REPEATED_WITNESS_KEY_HOLD".into())}
 if wa.freeze!=wb.freeze||wa.genesis!=wb.genesis||wa.rotations!=wb.rotations||wa.anchor!=wb.anchor{
  return Err("SIGNED_WITNESS_EQUIVOCATION_HOLD".into())}
 let bytes=read(Path::new(&a[3]),2048)?;
 if wa.anchor!=sha(&bytes)?{return Err("WITNESS_ANCHOR_MISMATCH_HOLD".into())}
 let (n,freeze,genesis)=anchor(&bytes)?;
 if wa.rotations!=n||wa.freeze!=freeze||wa.genesis!=genesis{return Err("WITNESS_HISTORICAL_CONTEXT_HOLD".into())}
 let out=Command::new(&a[5]).arg("verify").args([&a[2],&a[3],&wa.anchor,&a[4]]).output().map_err(|_|"NATIVE351_UNAVAILABLE_HOLD")?;
 if !out.status.success(){return Err("NATIVE351_PREFIX_REJECTED_HOLD".into())}
 let p=String::from_utf8(out.stdout).map_err(|_|"NATIVE351_UTF8_HOLD")?;
 if p.lines().count()!=1||!p.starts_with("SAPPHON351|1|comparison=PINNED_REVOCATION_PREFIX_MATCH_HOLD|")||
 !["|independent_witnesses=0|","|quorum_authority=NONE|","|admission=DENY|","|winner=NONE|","|recovery_authorized=false|","|decision=HOLD|watermark=.dlw"].iter().all(|x|p.contains(x)){return Err("NATIVE351_BOUNDARY_HOLD".into())}
 if bytes!=read(Path::new(&a[3]),2048)?{return Err("ANCHOR_RACE_HOLD".into())}
 Ok(format!("SAPPHON352|1|assessment=TWO_SIGNED_REVOCATION_WITNESSES_MATCH_HOLD|pinned_rotations={n}|cryptographic_signers=2|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw"))
}
fn compare(a:&[String])->Result<String,String>{
 // compare <receiptA> <sigA> <pubA> <pinA> <receiptB> <sigB> <pubB> <pinB>
 if a.len()!=10{return Err("COMPARE_ARGS_HOLD".into())}
 let x=signed(Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]),&a[5])?;
 let y=signed(Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),&a[9])?;
 if x.challenge!=y.challenge||x.freeze!=y.freeze||x.genesis!=y.genesis{return Err("DIFFERENT_WITNESS_CONTEXT_HOLD".into())}
 if x.rotations!=y.rotations{return Err("HISTORICAL_HIGHWATER_DISAGREEMENT_HOLD".into())}
 if x.anchor!=y.anchor{return Err("CONFLICTING_SIGNED_REVOCATION_HISTORY_HOLD".into())}
 Ok("SAPPHON352|1|comparison=SIGNED_CHECKPOINTS_MATCH_HOLD|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw".into())
}
fn run(a:&[String])->Result<String,String>{
 match a.get(1).map(String::as_str){
  Some("verify")=>run_verify(a),
  Some("compare")=>compare(a),
  _=>Err("USAGE verify <registry350> <anchor351> <revoked64> <rust351> <receiptA> <sigA> <keyA> <pinA> <receiptB> <sigB> <keyB> <pinB> <expected_challenge64> | compare <receiptA> <sigA> <keyA> <pinA> <receiptB> <sigB> <keyB> <pinB>".into())
 }
}
fn main(){let a:Vec<_>=env::args().collect();match run(&a){Ok(s)=>println!("{s}"),Err(e)=>{eprintln!("HOLD:{e}");exit(2)}}}
#[cfg(test)]mod tests{
 use super::*;
 fn sample()->String{format!("SAPPHON352WITNESS|1|witness={}|challenge={}|rotations=1|anchor_sha256={}|freeze_sha256={}|genesis_custodian={}|custody=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n","a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64))}
 #[test]fn sha_vector(){assert_eq!(sha(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")}
 #[test]fn canonical_and_rejection(){assert!(parse_receipt(sample().as_bytes()).is_ok());assert!(parse_receipt(sample().replace("rotations=1","rotations=01").as_bytes()).is_err());assert!(parse_receipt(sample().replace("decision=HOLD","decision=PASS").as_bytes()).is_err())}
}