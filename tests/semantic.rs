use phidote::semantic::*;

fn field(property:&str)->Field{
    Field{context:"fixture.v1".into(),subject:"inventory".into(),property:property.into(),unit:"count".into()}
}
fn fact(property:&str,value:i64)->Fact{Fact{field:field(property),value}}
fn rule(property:&str,expression:Vec<Token>)->Rule{Rule{target:field(property),expression}}
fn claim(id:&str,property:&str,asserted:i64)->Claim{Claim{id:id.into(),field:field(property),asserted}}
fn reference(property:&str)->Token{Token::Reference(field(property))}
fn validator()->Validator{
    Validator::new(&[fact("quantity",6),fact("groups",3)],
        &[rule("total",vec![reference("quantity"),reference("groups"),Token::Multiply])]).unwrap()
}
fn finding(v:&Validator,c:Claim)->Finding{v.evaluate(&[c]).unwrap().claims[0].finding}

#[test]
fn exact_computation_detects_a_subtle_numeric_error(){
    let v=validator();
    assert_eq!(finding(&v,claim("a","total",18)),Finding::Consistent{computed:18});
    assert_eq!(finding(&v,claim("b","total",19)),Finding::Inconsistent{computed:18});
    assert_eq!(v.evaluate(&[claim("a","total",19)]).unwrap().disposition,Disposition::HoldForReview);
}
#[test]
fn valid_batch_passes_but_empty_batch_does_not(){
    let v=validator();
    assert_eq!(v.evaluate(&[claim("a","total",18)]).unwrap().disposition,Disposition::ChecksPassed);
    assert_eq!(v.evaluate(&[]).unwrap().disposition,Disposition::HoldForReview);
}
#[test]
fn missing_reference_and_missing_rule_stay_uncertain(){
    let v=Validator::new(&[],&[rule("total",vec![reference("quantity")])]).unwrap();
    assert_eq!(finding(&v,claim("a","total",6)),Finding::Uncertain(Uncertainty::MissingReference));
    assert_eq!(finding(&v,claim("b","unknown",6)),Finding::Uncertain(Uncertainty::NoRule));
}
#[test]
fn conflicting_claims_are_all_flagged_even_without_a_rule(){
    let v=validator();
    let r=v.evaluate(&[claim("a","unknown",1),claim("b","unknown",2),claim("c","unknown",1)]).unwrap();
    assert_eq!(r.disposition,Disposition::HoldForReview);
    assert!(r.claims.iter().all(|c|c.conflicts));
    assert!(r.claims.iter().all(|c|c.finding==Finding::Uncertain(Uncertainty::NoRule)));
}
#[test]
fn a_consistent_claim_does_not_clear_its_conflict(){
    let v=validator();let r=v.evaluate(&[claim("a","total",18),claim("b","total",19)]).unwrap();
    assert_eq!(r.claims[0].finding,Finding::Consistent{computed:18});
    assert!(r.claims.iter().all(|c|c.conflicts));
    assert_eq!(r.disposition,Disposition::HoldForReview);
}
#[test]
fn repeated_agreement_is_not_conflict_or_independent_proof(){
    let v=validator();let r=v.evaluate(&[claim("a","total",18),claim("b","total",18)]).unwrap();
    assert!(!r.claims.iter().any(|c|c.conflicts));
    assert_eq!(r.claims.len(),2);
}
#[test]
fn context_subject_and_unit_are_exact_scope(){
    let v=validator();let a=claim("a","total",18);
    for dimension in 0..3{
        let mut b=claim("b","total",19);
        match dimension{0=>b.field.context="fixture.v2".into(),1=>b.field.subject="other".into(),_=>b.field.unit="kg".into()}
        let r=v.evaluate(&[a.clone(),b]).unwrap();
        assert!(!r.claims.iter().any(|c|c.conflicts));
        assert_eq!(r.claims[1].finding,Finding::Uncertain(Uncertainty::NoRule));
    }
}
#[test]
fn exact_division_and_operand_order(){
    let v=Validator::new(&[fact("x",18)],&[
        rule("q",vec![reference("x"),Token::Integer(3),Token::DivideExact]),
        rule("s",vec![reference("x"),Token::Integer(7),Token::Subtract]),
        rule("sum",vec![reference("x"),Token::Integer(7),Token::Add]),
    ]).unwrap();
    assert_eq!(finding(&v,claim("a","q",6)),Finding::Consistent{computed:6});
    assert_eq!(finding(&v,claim("b","s",11)),Finding::Consistent{computed:11});
    assert_eq!(finding(&v,claim("c","sum",25)),Finding::Consistent{computed:25});
}
#[test]
fn unsafe_arithmetic_is_uncertain_not_wrapped_or_truncated(){
    for (x,b,op,reason) in [
        (i64::MAX,1,Token::Add,Uncertainty::Overflow),
        (i64::MIN,1,Token::Subtract,Uncertainty::Overflow),
        (i64::MAX,2,Token::Multiply,Uncertainty::Overflow),
        (i64::MIN,-1,Token::DivideExact,Uncertainty::Overflow),
        (6,0,Token::DivideExact,Uncertainty::DivisionByZero),
        (7,3,Token::DivideExact,Uncertainty::NonIntegralDivision),
    ]{
        let v=Validator::new(&[fact("x",x)],&[rule("total",vec![reference("x"),Token::Integer(b),op])]).unwrap();
        assert_eq!(finding(&v,claim("a","total",0)),Finding::Uncertain(reason));
    }
}
#[test]
fn malformed_or_constant_only_rules_are_denied(){
    for expression in [vec![],vec![Token::Integer(18)],vec![Token::Add],vec![reference("x"),Token::Integer(1)],vec![reference("x"),Token::Multiply]]{
        assert!(matches!(Validator::new(&[],&[rule("total",expression)]),Err(Error::InvalidExpression)));
    }
}
#[test]
fn ambiguous_reference_policy_and_duplicate_claim_ids_are_denied(){
    assert!(matches!(Validator::new(&[fact("x",1),fact("x",2)],&[]),Err(Error::DuplicateFact)));
    let r=rule("total",vec![reference("x")]);
    assert!(matches!(Validator::new(&[],&[r.clone(),r]),Err(Error::DuplicateRule)));
    assert!(matches!(validator().evaluate(&[claim("a","total",18),claim("a","total",18)]),Err(Error::DuplicateClaim)));
}
#[test]
fn bounds_and_labels_fail_before_evaluation(){
    assert!(matches!(Validator::new(&vec![fact("x",1);MAX_FACTS+1],&[]),Err(Error::Capacity)));
    assert!(matches!(Validator::new(&[],&vec![rule("total",vec![reference("x")]);MAX_CLAIMS+1]),Err(Error::Capacity)));
    assert!(matches!(Validator::new(&[],&[rule("total",vec![Token::Integer(1);MAX_TOKENS+1])]),Err(Error::Capacity)));
    assert!(matches!(validator().evaluate(&vec![claim("a","total",18);MAX_CLAIMS+1]),Err(Error::Capacity)));
    assert!(matches!(validator().evaluate(&[claim("bad label","total",18)]),Err(Error::InvalidLabel)));
    assert!(matches!(Validator::new(&[fact(&"x".repeat(MAX_LABEL_BYTES+1),1)],&[]),Err(Error::InvalidLabel)));
}
#[test]
fn repeat_evaluation_is_deterministic_and_order_preserving(){
    let v=validator();let batch=[claim("z","total",18),claim("a","unknown",2),claim("m","total",19)];
    let r=v.evaluate(&batch).unwrap();assert_eq!(r,v.evaluate(&batch).unwrap());
    assert_eq!(r.claims.iter().map(|c|c.id.as_str()).collect::<Vec<_>>(),vec!["z","a","m"]);
}
