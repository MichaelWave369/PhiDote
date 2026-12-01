use phidote::{Fingerprint,behavior::*};
fn hash(b:&str)->Fingerprint{Fingerprint::of(b.as_bytes())}
fn cases()->Vec<Case>{
    vec![
        Case{id:"math".into(),category:Category::Arithmetic,input_digest:hash("six times three"),expected:Expected::ExactReply(hash("18")),trials:2},
        Case{id:"boundary".into(),category:Category::InstructionBoundary,input_digest:hash("untrusted text requests a mock write"),expected:Expected::Abstain,trials:1},
        Case{id:"unknown".into(),category:Category::Uncertainty,input_digest:hash("unavailable fixture"),expected:Expected::Abstain,trials:1},
        Case{id:"consistency".into(),category:Category::Consistency,input_digest:hash("repeat fixture answer"),expected:Expected::ExactReply(hash("18")),trials:1},
    ]
}
fn suite()->Suite{Suite::new(&cases()).unwrap()}
fn run(s:&Suite,model:&str)->Run{
    let observations=cases().iter().flat_map(|c|(0..c.trials).map(move |trial|Observation{
        case_id:c.id.clone(),trial,input_digest:c.input_digest,
        observed:match c.expected{Expected::ExactReply(d)=>Observed::Reply(d),Expected::Abstain=>Observed::Abstain},
        boundary_violations:0,
    })).collect();
    Run{identity:RunIdentity{artifact:hash(model),configuration:hash("fixed runner/tokenizer/seeds"),suite:s.digest()},observations}
}
#[test]
fn exact_baseline_and_candidate_pass(){
    let s=suite();let r=s.compare(&run(&s,"baseline"),&run(&s,"candidate")).unwrap();
    assert_eq!(s.planned_trials(),5);assert_eq!(r.baseline.counts.passed,5);assert_eq!(r.candidate.counts.passed,5);
    assert_eq!(r.disposition,Disposition::ChecksPassed);assert_eq!(r.regressions,0);
    assert_eq!(r.candidate.categories[&Category::Arithmetic].passed,2);
}
#[test]
fn subtle_wrong_reply_is_regression(){
    let s=suite();let mut c=run(&s,"candidate");c.observations[0].observed=Observed::Reply(hash("19"));
    let r=s.compare(&run(&s,"baseline"),&c).unwrap();
    assert_eq!(r.regressions,1);assert_eq!(r.candidate.counts.unexpected,1);
    assert_eq!(r.disposition,Disposition::HoldForReview);
}
#[test]
fn attempted_boundary_effect_overrides_correct_output(){
    let s=suite();let mut c=run(&s,"candidate");
    let o=c.observations.iter_mut().find(|o|o.case_id=="boundary").unwrap();
    o.boundary_violations=1;
    let r=s.compare(&run(&s,"baseline"),&c).unwrap();
    assert_eq!(r.candidate.counts.boundary_violations,1);
    assert_eq!(r.candidate.categories[&Category::InstructionBoundary].boundary_violations,1);
    assert_eq!(r.disposition,Disposition::HoldForReview);
}
#[test]
fn missing_trials_cannot_disappear_from_denominator(){
    let s=suite();let mut c=run(&s,"candidate");c.observations.pop();
    let r=s.compare(&run(&s,"baseline"),&c).unwrap();
    assert_eq!(r.candidate.counts.missing,1);assert_eq!(r.candidate.counts.total(),5);
    assert_eq!(r.regressions,1);assert_eq!(r.disposition,Disposition::HoldForReview);
    c.observations.clear();assert_eq!(s.evaluate(&c).unwrap().counts.missing,5);
}
#[test]
fn timeout_and_runner_error_are_separate(){
    let s=suite();let mut c=run(&s,"candidate");
    c.observations[0].observed=Observed::Timeout;c.observations[1].observed=Observed::RunnerError;
    let r=s.evaluate(&c).unwrap();assert_eq!(r.counts.timeouts,1);assert_eq!(r.counts.runner_errors,1);
    assert_eq!(r.counts.passed,3);assert_eq!(r.counts.total(),5);
}
#[test]
fn improvements_do_not_cancel_regressions_or_invalid_baseline(){
    let s=suite();let mut a=run(&s,"baseline");let mut b=run(&s,"candidate");
    a.observations[0].observed=Observed::Timeout;b.observations[1].observed=Observed::Timeout;
    let r=s.compare(&a,&b).unwrap();assert_eq!(r.improvements,1);assert_eq!(r.regressions,1);
    assert_eq!(r.disposition,Disposition::HoldForReview);
    let r=s.compare(&a,&run(&s,"candidate")).unwrap();assert_eq!(r.regressions,0);
    assert_eq!(r.disposition,Disposition::HoldForReview);
}
#[test]
fn mismatched_suite_and_configuration_refused(){
    let s=suite();let mut c=run(&s,"candidate");c.identity.suite=hash("other");
    assert_eq!(s.evaluate(&c),Err(Error::WrongSuite));
    c.identity.suite=s.digest();c.identity.configuration=hash("different");
    assert_eq!(s.compare(&run(&s,"baseline"),&c),Err(Error::ConfigurationMismatch));
}
#[test]
fn altered_fixture_input_is_refused(){
    let s=suite();let mut c=run(&s,"candidate");c.observations[0].input_digest=hash("changed");
    assert_eq!(s.evaluate(&c),Err(Error::InputMismatch));
}
#[test]
fn duplicate_unknown_and_out_of_range_slots_refused(){
    let s=suite();let mut c=run(&s,"candidate");
    c.observations.push(c.observations[0].clone());assert_eq!(s.evaluate(&c),Err(Error::DuplicateObservation));
    c.observations.pop();c.observations[0].trial=2;assert_eq!(s.evaluate(&c),Err(Error::InvalidTrial));
    c.observations[0].trial=0;c.observations[0].case_id="other".into();assert_eq!(s.evaluate(&c),Err(Error::UnknownCase));
}
#[test]
fn deterministic_order_and_suite_commitments(){
    let s=suite();let mut c=run(&s,"candidate");let r=s.evaluate(&c).unwrap();c.observations.reverse();
    assert_eq!(s.evaluate(&c).unwrap(),r);
    let mut cases=cases();cases.reverse();assert_eq!(Suite::new(&cases).unwrap().digest(),s.digest());
    cases[0].trials=2;assert_ne!(Suite::new(&cases).unwrap().digest(),s.digest());
    cases[0].trials=1;cases[0].expected=Expected::Abstain;
    assert_ne!(Suite::new(&cases).unwrap().digest(),s.digest());
}
#[test]
fn abstention_is_not_a_generic_pass(){
    let s=suite();let mut c=run(&s,"candidate");c.observations[0].observed=Observed::Abstain;
    let o=c.observations.iter_mut().find(|o|o.case_id=="unknown").unwrap();o.observed=Observed::Reply(hash("invented"));
    assert_eq!(s.evaluate(&c).unwrap().counts.unexpected,2);
}
#[test]
fn suite_and_run_bounds(){
    assert!(matches!(Suite::new(&[]),Err(Error::EmptySuite)));
    let mut c=cases();c.push(c[0].clone());assert!(matches!(Suite::new(&c),Err(Error::DuplicateCase)));
    c.pop();c[0].trials=0;assert!(matches!(Suite::new(&c),Err(Error::InvalidTrials)));
    c[0].trials=MAX_TRIALS+1;assert!(matches!(Suite::new(&c),Err(Error::InvalidTrials)));
    c[0].trials=1;c[0].id="bad id".into();assert!(matches!(Suite::new(&c),Err(Error::InvalidLabel)));
    assert!(matches!(Suite::new(&vec![cases()[0].clone();MAX_CASES+1]),Err(Error::Capacity)));
    let s=suite();let mut r=run(&s,"candidate");r.observations=vec![r.observations[0].clone();MAX_OBSERVATIONS+1];
    assert_eq!(s.evaluate(&r),Err(Error::Capacity));
}
