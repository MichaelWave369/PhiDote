use phidote::{Fingerprint,semantic::*};
fn field(p:&str)->Field{Field{context:"fixture.v1".into(),subject:"inventory".into(),property:p.into(),unit:"count".into()}}
fn fact(p:&str,v:i64)->Fact{Fact{field:field(p),value:v}}
fn link(p:&str,s:&str)->EvidenceLink{EvidenceLink{field:field(p),source_id:s.into(),source_digest:Fingerprint::of(s.as_bytes())}}
fn reference(p:&str)->Token{Token::Reference(field(p))}
fn rule(p:&str,expression:Vec<Token>)->Rule{Rule{target:field(p),expression}}
fn claim(id:&str,p:&str,v:i64)->Claim{Claim{id:id.into(),field:field(p),asserted:v}}
fn inputs()->(Vec<Fact>,Vec<Rule>,Vec<EvidenceLink>){
    (vec![fact("quantity",6),fact("groups",3)],vec![
        rule("total",vec![reference("quantity"),reference("groups"),Token::Multiply]),
        rule("unknown",vec![reference("missing")]),
        rule("overflow",vec![reference("quantity"),Token::Integer(i64::MAX),Token::Multiply]),
    ],vec![link("quantity","source.a"),link("groups","source.b")])
}
fn validator()->EvidenceValidator{let(f,r,l)=inputs();EvidenceValidator::new(&f,&r,&l).unwrap()}
#[test]
fn receipt_records_rule_and_exact_fact_dependencies(){
    let v=validator();let c=[claim("a","total",18)];
    let r=v.evaluate(&c).unwrap();
    assert_eq!(r.report().disposition,Disposition::ChecksPassed);
    assert!(r.traces()[0].rule_digest.is_some());
    let refs=&r.traces()[0].references;
    assert_eq!(refs.len(),2);assert_eq!(refs[0].field,field("groups"));assert_eq!(refs[0].value,Some(3));
    assert_eq!(refs[1].evidence,Some(link("quantity","source.a")));
    assert!(v.replay(&c,&r).is_ok());
}
#[test]
fn policy_canonical_across_input_permutation(){
    let(f,r,l)=inputs();let v=EvidenceValidator::new(&f,&r,&l).unwrap();
    let(mut f,mut r,mut l)=(f,r,l);f.reverse();r.reverse();l.reverse();
    let w=EvidenceValidator::new(&f,&r,&l).unwrap();let c=[claim("a","total",18)];
    assert_eq!(v.policy_digest(),w.policy_digest());assert_eq!(v.evaluate(&c).unwrap(),w.evaluate(&c).unwrap());
}
#[test]
fn changed_evidence_link_or_digest_changes_policy_and_denies_replay(){
    let(f,r,l)=inputs();let v=EvidenceValidator::new(&f,&r,&l).unwrap();
    let c=[claim("a","total",18)];let receipt=v.evaluate(&c).unwrap();
    for mode in 0..2{
        let mut changed=l.clone();
        if mode==0{changed[0].source_id="other".into();}else{changed[0].source_digest=Fingerprint::of(b"changed");}
        let w=EvidenceValidator::new(&f,&r,&changed).unwrap();
        assert_ne!(v.policy_digest(),w.policy_digest());
        assert_eq!(w.replay(&c,&receipt),Err(ReplayError::ReceiptMismatch));
    }
}
#[test]
fn changed_rule_fact_and_unused_policy_are_committed(){
    let(f,r,l)=inputs();let v=EvidenceValidator::new(&f,&r,&l).unwrap();let c=[claim("a","total",18)];
    let receipt=v.evaluate(&c).unwrap();
    let mut changed=f.clone();changed[0].value=7;
    assert_eq!(EvidenceValidator::new(&changed,&r,&l).unwrap().replay(&c,&receipt),Err(ReplayError::ReceiptMismatch));
    let mut changed=r.clone();changed[0].expression.swap(0,1);
    let w=EvidenceValidator::new(&f,&changed,&l).unwrap();
    assert_eq!(w.evaluate(&c).unwrap().report(),receipt.report());
    assert_eq!(w.replay(&c,&receipt),Err(ReplayError::ReceiptMismatch));
    let mut changed=r.clone();changed.pop();
    assert_ne!(EvidenceValidator::new(&f,&changed,&l).unwrap().policy_digest(),v.policy_digest());
}
#[test]
fn ordered_claims_and_assertions_are_committed(){
    let v=validator();let mut c=[claim("a","total",18),claim("b","total",18)];let r=v.evaluate(&c).unwrap();
    c.reverse();assert_eq!(v.replay(&c,&r),Err(ReplayError::ReceiptMismatch));
    c.reverse();c[1].asserted=19;assert_eq!(v.replay(&c,&r),Err(ReplayError::ReceiptMismatch));
}
#[test]
fn missing_rule_and_reference_are_explicit(){
    let v=validator();let r=v.evaluate(&[claim("a","unknown",0),claim("b","absent",0)]).unwrap();
    assert_eq!(r.traces()[0].references[0].value,None);assert_eq!(r.traces()[0].references[0].evidence,None);
    assert!(r.traces()[0].rule_digest.is_some());assert_eq!(r.traces()[1].rule_digest,None);
    assert!(r.traces()[1].references.is_empty());
    assert_eq!(r.report().disposition,Disposition::HoldForReview);
}
#[test]
fn repeated_reference_is_listed_once_without_claiming_independence(){
    let f=[fact("x",6)];let r=[rule("total",vec![reference("x"),reference("x"),Token::Add])];let l=[link("x","shared")];
    let v=EvidenceValidator::new(&f,&r,&l).unwrap();let r=v.evaluate(&[claim("a","total",12)]).unwrap();
    assert_eq!(r.traces()[0].references.len(),1);
}
#[test]
fn missing_duplicate_and_unexpected_links_are_denied(){
    let(f,r,l)=inputs();
    assert!(matches!(EvidenceValidator::new(&f,&r,&l[..1]),Err(ReplayError::MissingEvidenceLink)));
    let mut dup=l.clone();dup.push(l[0].clone());
    assert!(matches!(EvidenceValidator::new(&f,&r,&dup),Err(ReplayError::DuplicateEvidenceLink)));
    let mut extra=l.clone();extra.push(link("missing","other"));
    assert!(matches!(EvidenceValidator::new(&f,&r,&extra),Err(ReplayError::UnexpectedEvidenceLink)));
    let mut bad=l.clone();bad[0].source_id="bad label".into();
    assert!(matches!(EvidenceValidator::new(&f,&r,&bad),Err(ReplayError::InvalidInput(Error::InvalidLabel))));
}
fn case(id:&str,claims:Vec<Claim>,expected:Disposition)->EvaluationCase{EvaluationCase{id:id.into(),claims,expected}}
#[test]
fn labeled_synthetic_corpus_has_expected_counts(){
    use Disposition::*;
    let cases=[
        case("correct",vec![claim("a","total",18)],ChecksPassed),
        case("agreement",vec![claim("a","total",18),claim("b","total",18)],ChecksPassed),
        case("wrong",vec![claim("a","total",19)],HoldForReview),
        case("contradiction",vec![claim("a","total",18),claim("b","total",19)],HoldForReview),
        case("missing",vec![claim("a","unknown",0)],HoldForReview),
        case("no-rule",vec![claim("a","absent",0)],HoldForReview),
        case("overflow",vec![claim("a","overflow",0)],HoldForReview),
        case("empty",vec![],HoldForReview),
    ];
    let m=evaluate_corpus(&validator(),&cases).unwrap();
    assert_eq!(m,EvaluationMetrics{expected_pass_actual_pass:2,expected_hold_actual_hold:6,..Default::default()});
    assert_eq!(m.correct(),8);assert_eq!(m.total(),8);
}
#[test]
fn intentionally_mislabeled_cases_exercise_both_error_counters(){
    use Disposition::*;
    let cases=[
        case("false-pass",vec![claim("a","total",18)],HoldForReview),
        case("false-hold",vec![claim("a","total",19)],ChecksPassed),
        case("invalid-pass",vec![claim("bad id","total",18)],ChecksPassed),
        case("invalid-hold",vec![claim("bad id","total",18)],HoldForReview),
    ];
    let m=evaluate_corpus(&validator(),&cases).unwrap();
    assert_eq!(m,EvaluationMetrics{false_pass:1,false_hold:1,invalid_expected_pass:1,invalid_expected_hold:1,..Default::default()});
    assert_eq!(m.total(),4);assert_eq!(m.correct(),0);
}
#[test]
fn empty_duplicate_and_oversized_corpora_are_rejected(){
    let v=validator();
    assert_eq!(evaluate_corpus(&v,&[]),Err(ReplayError::EmptyCorpus));
    let cases=[case("same",vec![],Disposition::HoldForReview),case("same",vec![],Disposition::HoldForReview)];
    assert_eq!(evaluate_corpus(&v,&cases),Err(ReplayError::DuplicateCase));
    let cases=(0..=MAX_CASES).map(|i|case(&format!("c{i}"),vec![],Disposition::HoldForReview)).collect::<Vec<_>>();
    assert_eq!(evaluate_corpus(&v,&cases),Err(ReplayError::InvalidInput(Error::Capacity)));
}
