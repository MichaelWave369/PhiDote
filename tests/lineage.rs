use phidote::{Fingerprint,semantic::Field,semantic::lineage::*};
fn field()->Field{Field{context:"fixture.v1".into(),subject:"sample".into(),property:"count".into(),unit:"items".into()}}
fn source(id:&str,bytes:&str,origin:Origin)->Source{Source{id:id.into(),digest:Fingerprint::of(bytes.as_bytes()),origin}}
fn root(id:&str,domain:&str)->Source{source(id,id,Origin::ReviewedRoot{domain:domain.into()})}
fn derived(id:&str,parents:&[&str])->Source{source(id,id,Origin::Derived{parents:parents.iter().map(|p|(*p).into()).collect()})}
fn unknown(id:&str)->Source{source(id,id,Origin::UnknownRoot)}
fn obs(id:&str,source:&str,value:i64)->Observation{Observation{id:id.into(),source_id:source.into(),field:field(),value}}
#[test]
fn independent_reviewed_roots_can_meet_threshold(){
    let l=Lineage::new(&[root("a","lab-a"),root("b","lab-b")]).unwrap();
    let r=l.assess(&field(),18,&[obs("x","a",18),obs("y","b",18)],2).unwrap();
    assert_eq!(r.reviewed_support_groups,2);
    assert_eq!(r.disposition,Disposition::CorroboratedUnderDeclaredLineage);
}
#[test]
fn three_hundred_sixty_nine_copies_count_as_one(){
    let mut sources=vec![root("original","lab-a")];let mut observations=Vec::new();
    for i in 0..369{
        let id=format!("copy-{i}");sources.push(derived(&id,&["original"]));observations.push(obs(&id,&id,18));
    }
    let l=Lineage::new(&sources).unwrap();
    let r=l.assess(&field(),18,&observations,2).unwrap();
    assert_eq!(r.matching_observations,369);assert_eq!(r.reviewed_support_groups,1);
    assert_eq!(r.disposition,Disposition::HoldForReview);
}
#[test]
fn exact_byte_aliases_and_shared_domains_merge(){
    let mut alias=root("b","other");alias.digest=Fingerprint::of(b"a");
    let l=Lineage::new(&[root("a","lab"),alias,root("c","other")]).unwrap();
    let r=l.assess(&field(),18,&[obs("x","a",18),obs("y","b",18),obs("z","c",18)],2).unwrap();
    assert_eq!(r.groups.len(),1);assert_eq!(r.reviewed_support_groups,1);
}
#[test]
fn unobserved_synthesis_conservatively_merges_ancestry(){
    let l=Lineage::new(&[root("a","lab-a"),root("b","lab-b"),derived("synthesis",&["a","b"])]).unwrap();
    let r=l.assess(&field(),18,&[obs("x","a",18),obs("y","b",18)],2).unwrap();
    assert_eq!(r.reviewed_support_groups,1);assert_eq!(r.groups[0].group_id,"a");
}
#[test]
fn unknown_ancestry_never_counts_and_holds_even_with_reviewed_support(){
    let l=Lineage::new(&[root("a","lab-a"),root("b","lab-b"),unknown("u"),derived("d",&["u"])]).unwrap();
    let r=l.assess(&field(),18,&[obs("x","a",18),obs("y","b",18),obs("z","d",18)],2).unwrap();
    assert_eq!(r.reviewed_support_groups,2);assert_eq!(r.unresolved_groups,1);assert_eq!(r.disposition,Disposition::HoldForReview);
    let l=Lineage::new(&[root("a","lab-a"),unknown("u"),derived("d",&["a","u"])]).unwrap();
    assert_eq!(l.assess(&field(),18,&[obs("x","a",18)],2).unwrap().reviewed_support_groups,0);
}
#[test]
fn minority_contradiction_is_never_erased_by_agreement(){
    let l=Lineage::new(&[root("a","lab-a"),root("b","lab-b"),root("c","lab-c")]).unwrap();
    let r=l.assess(&field(),18,&[obs("x","a",18),obs("y","b",18),obs("z","c",19)],2).unwrap();
    assert_eq!(r.reviewed_support_groups,2);assert_eq!(r.contradiction_groups,1);
    assert_eq!(r.disposition,Disposition::HoldForReview);
}
#[test]
fn conflicting_observations_within_component_do_not_count_as_support(){
    let l=Lineage::new(&[root("a","lab"),derived("b",&["a"])]).unwrap();
    let r=l.assess(&field(),18,&[obs("x","a",18),obs("y","b",19)],2).unwrap();
    assert_eq!(r.reviewed_support_groups,0);assert!(r.groups[0].supports&&r.groups[0].contradicts);
    assert_eq!(r.groups[0].observation_ids,vec!["x".to_string(),"y".to_string()]);
}
#[test]
fn exact_scope_and_duplicate_observation_controls(){
    let l=Lineage::new(&[root("a","lab-a"),root("b","lab-b")]).unwrap();
    let mut other=obs("z","b",19);other.field.context="fixture.v2".into();
    let r=l.assess(&field(),18,&[obs("x","a",18),obs("y","b",18),other],2).unwrap();
    assert_eq!(r.matching_observations,2);assert_eq!(r.disposition,Disposition::CorroboratedUnderDeclaredLineage);
    assert_eq!(l.assess(&field(),18,&[obs("x","a",18),obs("x","b",18)],2),Err(Error::DuplicateObservation));
    assert_eq!(l.assess(&field(),18,&[obs("x","missing",18)],2),Err(Error::UnknownSource));
}
#[test]
fn invalid_graphs_are_rejected(){
    assert!(matches!(Lineage::new(&[root("a","lab"),root("a","other")]),Err(Error::DuplicateSource)));
    assert!(matches!(Lineage::new(&[derived("a",&["missing"])]),Err(Error::UnknownParent)));
    assert!(matches!(Lineage::new(&[root("a","lab"),derived("b",&["a","a"])]),Err(Error::DuplicateParent)));
    assert!(matches!(Lineage::new(&[derived("a",&[])]),Err(Error::InvalidOrigin)));
    assert!(matches!(Lineage::new(&[derived("a",&["a"])]),Err(Error::Cycle)));
    assert!(matches!(Lineage::new(&[derived("a",&["b"]),derived("b",&["a"])]),Err(Error::Cycle)));
}
#[test]
fn deterministic_report_under_input_permutation(){
    let mut sources=vec![root("z","lab-a"),derived("a",&["z"]),root("m","lab-b")];
    let mut observations=vec![obs("z","z",18),obs("a","a",18),obs("m","m",18)];
    let r=Lineage::new(&sources).unwrap().assess(&field(),18,&observations,2).unwrap();
    sources.reverse();observations.reverse();
    assert_eq!(r,Lineage::new(&sources).unwrap().assess(&field(),18,&observations,2).unwrap());
}
#[test]
fn empty_and_insufficient_evidence_hold_and_threshold_is_bounded(){
    let l=Lineage::new(&[]).unwrap();
    assert_eq!(l.assess(&field(),18,&[],2).unwrap().disposition,Disposition::HoldForReview);
    assert_eq!(l.assess(&field(),18,&[],1),Err(Error::InvalidThreshold));
    assert_eq!(l.assess(&field(),18,&[],MAX_SOURCES+1),Err(Error::InvalidThreshold));
}
#[test]
fn source_parent_observation_and_label_bounds(){
    assert!(matches!(Lineage::new(&vec![root("a","lab");MAX_SOURCES+1]),Err(Error::Capacity)));
    let parent_ids=(0..MAX_PARENTS+1).map(|i|format!("p{i}")).collect::<Vec<_>>();
    let refs=parent_ids.iter().map(String::as_str).collect::<Vec<_>>();
    assert!(matches!(Lineage::new(&[derived("a",&refs)]),Err(Error::Capacity)));
    assert!(matches!(Lineage::new(&[root("bad id","lab")]),Err(Error::InvalidLabel)));
    assert!(matches!(Lineage::new(&[root("a","bad domain")]),Err(Error::InvalidLabel)));
    let l=Lineage::new(&[root("a","lab")]).unwrap();
    assert_eq!(l.assess(&field(),18,&vec![obs("x","a",18);MAX_OBSERVATIONS+1],2),Err(Error::Capacity));
}
