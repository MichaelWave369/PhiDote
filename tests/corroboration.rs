use phidote::{Fingerprint,semantic::{Claim,Field,Fact,Rule,Token,EvidenceLink,EvidenceValidator,
    lineage::{Source,Origin,Observation},corroboration::{EvidenceBoundary,Disposition,Error}},
    durable::{IndexedStore,IndexRevoke,OperatorKeys,SqliteAnchor,sign_index_revoke}};
use std::{path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
const ID:[u8;32]=[81;32];const J:[u8;32]=[82;32];const Q:[u8;32]=[83;32];const A:[u8;32]=[84;32];const R:[u8;32]=[85;32];const C:[u8;32]=[86;32];
static COUNT:AtomicU64=AtomicU64::new(0);
fn field(p:&str)->Field{Field{context:"fixture.v1".into(),subject:"inventory".into(),property:p.into(),unit:"count".into()}}
fn root(id:&str)->Source{Source{id:id.into(),digest:Fingerprint::of(id.as_bytes()),origin:Origin::ReviewedRoot{domain:id.into()}}}
fn sources()->Vec<Source>{vec![root("a"),root("b"),Source{id:"copy".into(),digest:Fingerprint::of(b"copy"),origin:Origin::Derived{parents:vec!["a".into()]}}]}
fn semantic()->EvidenceValidator{
    EvidenceValidator::new(&[Fact{field:field("input"),value:18}],&[Rule{target:field("total"),expression:vec![Token::Reference(field("input"))]}],
        &[EvidenceLink{field:field("input"),source_id:"copy".into(),source_digest:Fingerprint::of(b"copy")}]).unwrap()
}
fn boundary()->EvidenceBoundary{EvidenceBoundary::new(semantic(),&sources(),2).unwrap()}
fn claims()->Vec<Claim>{vec![Claim{id:"claim".into(),field:field("total"),asserted:18}]}
fn obs(id:&str,s:&str,value:i64)->Observation{Observation{id:id.into(),source_id:s.into(),field:field("total"),value}}
fn observations()->Vec<Observation>{vec![obs("x","copy",18),obs("y","b",18)]}
struct F(PathBuf);
impl F{
    fn new()->Self{
        let p=std::env::temp_dir().join(format!("phidote-corroboration-{}-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),COUNT.fetch_add(1,Ordering::Relaxed)));
        std::fs::create_dir(&p).unwrap();Self(p)
    }
    fn create(&self)->IndexedStore<SqliteAnchor>{IndexedStore::create_local(&self.0.join("j"),&self.0.join("a"),&self.0.join("i"),J,ID,OperatorKeys::new(Q,A,R,C).unwrap()).unwrap()}
}
impl Drop for F{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
fn revoke(i:&mut IndexedStore<SqliteAnchor>,digest:Fingerprint){
    let r=IndexRevoke{store_id:ID,previous:i.head().unwrap(),digest};i.revoke(&r,&sign_index_revoke(&R,&r).unwrap()).unwrap();
}
#[test]
fn both_semantic_and_lineage_checks_required(){
    let b=boundary();let c=claims();let o=observations();
    assert_eq!(b.evaluate(&c,&o).unwrap().disposition(),Disposition::EligibleUnderDeclaredEvidence);
    assert_eq!(b.evaluate(&c,&o[..1]).unwrap().disposition(),Disposition::HoldForReview);
    let mut wrong=c.clone();wrong[0].asserted=19;
    assert_eq!(b.evaluate(&wrong,&[obs("x","copy",19),obs("y","b",19)]).unwrap().disposition(),Disposition::HoldForReview);
}
#[test]
fn contradictory_observation_preserves_hold(){
    let b=boundary();let mut o=observations();o.push(obs("z","a",19));
    let r=b.evaluate(&claims(),&o).unwrap();assert_eq!(r.disposition(),Disposition::HoldForReview);
    assert_eq!(r.reports()[0].contradiction_groups,1);
}
#[test]
fn unknown_or_changed_evidence_link_refused(){
    let mut s=sources();s.pop();
    assert!(matches!(EvidenceBoundary::new(semantic(),&s,2),Err(Error::EvidenceMismatch)));
    let mut s=sources();s[2].digest=Fingerprint::of(b"changed");
    assert!(matches!(EvidenceBoundary::new(semantic(),&s,2),Err(Error::EvidenceMismatch)));
}
#[test]
fn canonical_graph_and_observation_permutations(){
    let b=boundary();let c=claims();let mut o=observations();let r=b.evaluate(&c,&o).unwrap();
    let mut s=sources();s.reverse();o.reverse();
    let w=EvidenceBoundary::new(semantic(),&s,2).unwrap();
    assert_eq!(w.evaluate(&c,&o).unwrap(),r);
}
#[test]
fn changed_lineage_even_with_same_result_invalidates_receipt(){
    let f=F::new();let mut i=f.create();let b=boundary();let c=claims();let o=observations();let r=b.evaluate(&c,&o).unwrap();
    let mut s=sources();s[0].origin=Origin::ReviewedRoot{domain:"new-domain".into()};
    let w=EvidenceBoundary::new(semantic(),&s,2).unwrap();
    assert_ne!(w.evaluate(&c,&o).unwrap().lineage_digest(),r.lineage_digest());
    assert!(matches!(w.check_live(&mut i,&c,&o,&r),Err(Error::StaleReceipt)));
}
#[test]
fn live_receipt_then_root_revocation_denies_derivative(){
    let f=F::new();let mut i=f.create();let b=boundary();let c=claims();let o=observations();let r=b.evaluate(&c,&o).unwrap();
    let live=b.check_live(&mut i,&c,&o,&r).unwrap();assert_eq!(live.generation_id,ID);
    assert_eq!(live.disposition,Disposition::EligibleUnderDeclaredEvidence);
    revoke(&mut i,Fingerprint::of(b"a"));
    assert!(matches!(b.check_live(&mut i,&c,&o,&r),Err(Error::Index(phidote::artifact::Error::RevokedContent))));
}
#[test]
fn revoked_receipt_and_derivative_and_policy_are_denied(){
    for kind in 0..3{
        let f=F::new();let mut i=f.create();let b=boundary();let c=claims();let o=observations();let r=b.evaluate(&c,&o).unwrap();
        revoke(&mut i,match kind{0=>r.digest(),1=>Fingerprint::of(b"copy"),_=>r.semantic().policy_digest()});
        assert!(matches!(b.check_live(&mut i,&c,&o,&r),Err(Error::Index(phidote::artifact::Error::RevokedContent))));
    }
}
#[test]
fn altered_observations_and_threshold_deny_replay(){
    let f=F::new();let mut i=f.create();let b=boundary();let c=claims();let mut o=observations();let r=b.evaluate(&c,&o).unwrap();
    o[0].id="new".into();
    assert!(matches!(b.check_live(&mut i,&c,&o,&r),Err(Error::StaleReceipt)));
    let w=EvidenceBoundary::new(semantic(),&sources(),3).unwrap();
    assert!(matches!(w.check_live(&mut i,&c,&observations(),&r),Err(Error::StaleReceipt)));
}
#[test]
fn halted_index_denies_live_check(){
    let f=F::new();let mut i=f.create();let b=boundary();let c=claims();let o=observations();let r=b.evaluate(&c,&o).unwrap();
    let db=rusqlite::Connection::open(f.0.join("i")).unwrap();db.execute("UPDATE active SET halted=1",[]).unwrap();
    assert!(matches!(b.check_live(&mut i,&c,&o,&r),Err(Error::Index(_))));
}
#[test]
fn empty_claim_batch_validates_observations_and_holds(){
    let b=boundary();assert_eq!(b.evaluate(&[],&observations()).unwrap().disposition(),Disposition::HoldForReview);
    assert!(matches!(b.evaluate(&[],&[obs("x","missing",18)]),Err(Error::Lineage(_))));
}
