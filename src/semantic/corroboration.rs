//! Bind semantic checks to a reviewed lineage snapshot and live denial index.
//! This is conservative snapshot eligibility, not truth or runtime permission.
use super::{Claim, EvidenceReceipt, EvidenceValidator, ReplayError, Disposition as SemanticDisposition};
use super::lineage::{self, Lineage, Source, Origin, Observation, MAX_SOURCES, MAX_OBSERVATIONS};
use crate::{Fingerprint,durable::{IndexedStore,TrustedAnchor}};
use sha2::{Digest,Sha256};
use std::collections::{BTreeMap,BTreeSet};

#[derive(Debug)]
pub enum Error {
    Semantic(ReplayError),
    Lineage(lineage::Error),
    EvidenceMismatch,
    StaleReceipt,
    Index(crate::artifact::Error),
}
pub type Result<T> = std::result::Result<T,Error>;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Disposition { EligibleUnderDeclaredEvidence, HoldForReview }

/// Opaque process-local receipt. The host must retain the independently
/// trusted policy, graph, observations and exact claim inputs for replay.
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct BoundReceipt {
    semantic:EvidenceReceipt,
    lineage_digest:Fingerprint,
    observation_digest:Fingerprint,
    minimum:usize,
    reports:Vec<lineage::Report>,
    disposition:Disposition,
    digest:Fingerprint,
}
impl BoundReceipt {
    pub fn semantic(&self)->&EvidenceReceipt{&self.semantic}
    pub fn lineage_digest(&self)->Fingerprint{self.lineage_digest}
    pub fn observation_digest(&self)->Fingerprint{self.observation_digest}
    pub fn reports(&self)->&[lineage::Report]{&self.reports}
    pub fn disposition(&self)->Disposition{self.disposition}
    pub fn digest(&self)->Fingerprint{self.digest}
}

struct Transcript(Sha256);
impl Transcript{
    fn new(domain:&[u8])->Self{let mut h=Sha256::new();h.update(domain);Self(h)}
    fn n(&mut self,n:usize){self.0.update((n as u64).to_be_bytes());}
    fn byte(&mut self,n:u8){self.0.update([n]);}
    fn text(&mut self,s:&str){self.n(s.len());self.0.update(s.as_bytes());}
    fn hash(&mut self,d:Fingerprint){self.0.update(d.0);}
    fn field(&mut self,f:&super::Field){
        self.text(&f.context);self.text(&f.subject);self.text(&f.property);self.text(&f.unit);
    }
    fn end(self)->Fingerprint{Fingerprint(self.0.finalize().into())}
}
fn graph_hash(sources:&BTreeMap<String,Source>)->Fingerprint{
    let mut t=Transcript::new(b"PhiDote/lineage-graph/v1\0");
    t.n(sources.len());
    for s in sources.values(){
        t.text(&s.id);t.hash(s.digest);
        match &s.origin{
            Origin::ReviewedRoot{domain}=>{t.byte(0);t.text(domain);}
            Origin::UnknownRoot=>t.byte(1),
            Origin::Derived{parents}=>{
                t.byte(2);let mut parents=parents.clone();parents.sort();t.n(parents.len());
                for p in parents{t.text(&p);}
            }
        }
    }
    t.end()
}
fn observation_hash(observations:&[Observation])->Fingerprint{
    let mut t=Transcript::new(b"PhiDote/lineage-observations/v1\0");
    let mut ordered=observations.iter().collect::<Vec<_>>();ordered.sort_by(|a,b|a.id.cmp(&b.id));
    t.n(ordered.len());
    for o in ordered{t.text(&o.id);t.text(&o.source_id);t.field(&o.field);t.0.update(o.value.to_be_bytes());}
    t.end()
}
fn bound_hash(r:&BoundReceipt)->Fingerprint{
    let mut t=Transcript::new(b"PhiDote/bound-evidence/v1\0");
    t.hash(r.semantic.receipt_digest());t.hash(r.lineage_digest);t.hash(r.observation_digest);
    t.n(r.minimum);t.byte(u8::from(r.disposition==Disposition::EligibleUnderDeclaredEvidence));
    t.n(r.reports.len());
    for report in &r.reports{
        t.byte(u8::from(report.disposition==lineage::Disposition::CorroboratedUnderDeclaredLineage));
        t.n(report.matching_observations);t.n(report.reviewed_support_groups);
        t.n(report.contradiction_groups);t.n(report.unresolved_groups);t.n(report.groups.len());
        for g in &report.groups{
            t.text(&g.group_id);t.byte(u8::from(g.reviewed));t.byte(u8::from(g.supports));t.byte(u8::from(g.contradicts));
            t.n(g.observation_ids.len());for id in &g.observation_ids{t.text(id);}
        }
    }
    t.end()
}

/// Complete reviewed policy snapshot. All registered graph sources, even
/// unused ones, are checked for revocation. This deliberately over-holds
/// rather than silently dropping contradictory or contaminated evidence.
pub struct EvidenceBoundary {
    semantic:EvidenceValidator,
    lineage:Lineage,
    sources:BTreeMap<String,Source>,
    graph_digest:Fingerprint,
    minimum:usize,
}
impl EvidenceBoundary {
    pub fn new(semantic:EvidenceValidator,sources:&[Source],minimum:usize)->Result<Self>{
        if !(2..=MAX_SOURCES).contains(&minimum){return Err(Error::Lineage(lineage::Error::InvalidThreshold));}
        let lineage=Lineage::new(sources).map_err(Error::Lineage)?;
        let sources=sources.iter().map(|s|(s.id.clone(),s.clone())).collect::<BTreeMap<_,_>>();
        for link in semantic.links.values(){
            if sources.get(&link.source_id).map(|s|s.digest)!=Some(link.source_digest){
                return Err(Error::EvidenceMismatch);
            }
        }
        let graph_digest=graph_hash(&sources);
        Ok(Self{semantic,lineage,sources,graph_digest,minimum})
    }

    /// Host-supplied observations must cover the claims under review. A
    /// receipt does not authenticate observation extraction or completeness.
    pub fn evaluate(&self,claims:&[Claim],observations:&[Observation])->Result<BoundReceipt>{
        if observations.len()>MAX_OBSERVATIONS{return Err(Error::Lineage(lineage::Error::Capacity));}
        let semantic=self.semantic.evaluate(claims).map_err(Error::Semantic)?;
        // Validate observations even on empty claim batches.
        let mut ids=BTreeSet::new();
        for o in observations{
            if !super::label(&o.id)||!super::label(&o.source_id)||!o.field.valid(){
                return Err(Error::Lineage(lineage::Error::InvalidLabel));
            }
            if !ids.insert(&o.id){return Err(Error::Lineage(lineage::Error::DuplicateObservation));}
            if !self.sources.contains_key(&o.source_id){return Err(Error::Lineage(lineage::Error::UnknownSource));}
        }
        let mut reports=Vec::with_capacity(claims.len());
        let mut passed=semantic.report().disposition==SemanticDisposition::ChecksPassed;
        for claim in claims{
            let r=self.lineage.assess(&claim.field,claim.asserted,observations,self.minimum).map_err(Error::Lineage)?;
            if r.disposition!=lineage::Disposition::CorroboratedUnderDeclaredLineage{passed=false;}
            reports.push(r);
        }
        let mut r=BoundReceipt{semantic,lineage_digest:self.graph_digest,
            observation_digest:observation_hash(observations),minimum:self.minimum,reports,
            disposition:if passed{Disposition::EligibleUnderDeclaredEvidence}else{Disposition::HoldForReview},
            digest:Fingerprint::of(b"")};
        r.digest=bound_hash(&r);Ok(r)
    }

    /// Recompute exact evidence and check all registered source digests plus
    /// the policy/claim/graph/observation/receipt commitments against the
    /// current protected index. No detached receipt can authorize release.
    pub fn check_live<A:TrustedAnchor>(&self,index:&mut IndexedStore<A>,
        claims:&[Claim],observations:&[Observation],expected:&BoundReceipt)->Result<LiveFinding>{
        let actual=self.evaluate(claims,observations)?;
        if &actual!=expected{return Err(Error::StaleReceipt);}
        let mut digests=self.sources.values().map(|s|s.digest).collect::<Vec<_>>();
        digests.extend([actual.semantic.policy_digest(),actual.semantic.claim_digest(),
            actual.semantic.receipt_digest(),actual.lineage_digest,actual.observation_digest,actual.digest]);
        let generation_id=index.check_evidence_digests(&digests).map_err(Error::Index)?;
        Ok(LiveFinding{generation_id,receipt_digest:actual.digest,disposition:actual.disposition})
    }
}

/// Snapshot only, not a durable or revocable authorization token.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct LiveFinding{
    pub generation_id:[u8;32],
    pub receipt_digest:Fingerprint,
    pub disposition:Disposition,
}
