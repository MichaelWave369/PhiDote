//! Deterministic evidence-linked receipts and labeled batch evaluation.
//! Fingerprints are commitments, not signatures or proof of source truth.
use super::*;
use crate::Fingerprint;
use sha2::{Digest,Sha256};

pub const MAX_CASES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceLink {
    pub field: Field,
    pub source_id: String,
    pub source_digest: Fingerprint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceTrace {
    pub field: Field,
    pub value: Option<i64>,
    pub evidence: Option<EvidenceLink>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimTrace {
    pub id: String,
    pub rule_digest: Option<Fingerprint>,
    /// All distinct references declared by the rule, including missing ones.
    /// Not a dynamic instruction trace; evaluation may stop at an earlier error.
    pub references: Vec<ReferenceTrace>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceReceipt {
    policy_digest: Fingerprint,
    claim_digest: Fingerprint,
    report: Report,
    traces: Vec<ClaimTrace>,
    receipt_digest: Fingerprint,
}
impl EvidenceReceipt {
    pub fn policy_digest(&self)->Fingerprint { self.policy_digest }
    pub fn claim_digest(&self)->Fingerprint { self.claim_digest }
    pub fn report(&self)->&Report { &self.report }
    pub fn traces(&self)->&[ClaimTrace] { &self.traces }
    pub fn receipt_digest(&self)->Fingerprint { self.receipt_digest }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ReplayError {
    InvalidInput(Error),
    MissingEvidenceLink,
    DuplicateEvidenceLink,
    UnexpectedEvidenceLink,
    ReceiptMismatch,
    DuplicateCase,
    EmptyCorpus,
}

// Explicit versioned binary encoding; no Debug/JSON formatting, platform
// integers or map insertion order enter the digest.
struct Transcript(Sha256);
impl Transcript {
    fn new(domain: &[u8])->Self { let mut h=Sha256::new(); h.update(domain); Self(h) }
    fn byte(&mut self,x:u8){self.0.update([x]);}
    fn count(&mut self,x:usize){self.0.update((x as u64).to_be_bytes());}
    fn int(&mut self,x:i64){self.0.update(x.to_be_bytes());}
    fn text(&mut self,x:&str){self.count(x.len());self.0.update(x.as_bytes());}
    fn hash(&mut self,x:Fingerprint){self.0.update(x.0);}
    fn field(&mut self,x:&Field){
        self.text(&x.context);self.text(&x.subject);self.text(&x.property);self.text(&x.unit);
    }
    fn end(self)->Fingerprint{Fingerprint(self.0.finalize().into())}
}

fn rule_hash(field:&Field,tokens:&[Token])->Fingerprint{
    let mut t=Transcript::new(b"PhiDote/semantic-rule/v1\0");
    t.field(field);t.count(tokens.len());
    for token in tokens {
        match token{
            Token::Integer(x)=>{t.byte(0);t.int(*x);}
            Token::Reference(f)=>{t.byte(1);t.field(f);}
            Token::Add=>t.byte(2),
            Token::Subtract=>t.byte(3),
            Token::Multiply=>t.byte(4),
            Token::DivideExact=>t.byte(5),
        }
    }
    t.end()
}
fn policy_hash(v:&Validator,links:&BTreeMap<Field,EvidenceLink>)->Fingerprint{
    let mut t=Transcript::new(b"PhiDote/semantic-policy/v1\0");
    t.count(v.facts.len());
    for (f,value) in &v.facts{
        t.field(f);t.int(*value);
        let link=&links[f];t.text(&link.source_id);t.hash(link.source_digest);
    }
    t.count(v.rules.len());
    for (f,r) in &v.rules{t.hash(rule_hash(f,r));}
    t.end()
}
fn claim_hash(claims:&[Claim])->Fingerprint{
    let mut t=Transcript::new(b"PhiDote/semantic-claims/v1\0");
    t.count(claims.len());
    for c in claims{t.text(&c.id);t.field(&c.field);t.int(c.asserted);}
    t.end()
}
fn receipt_hash(policy:Fingerprint,claims:Fingerprint,report:&Report,traces:&[ClaimTrace])->Fingerprint{
    let mut t=Transcript::new(b"PhiDote/semantic-receipt/v1\0");
    t.hash(policy);t.hash(claims);
    t.byte(match report.disposition{Disposition::ChecksPassed=>1,Disposition::HoldForReview=>0});
    t.count(report.claims.len());
    for (c,trace) in report.claims.iter().zip(traces){
        t.text(&c.id);t.byte(u8::from(c.conflicts));
        match c.finding{
            Finding::Consistent{computed}=>{t.byte(0);t.int(computed);}
            Finding::Inconsistent{computed}=>{t.byte(1);t.int(computed);}
            Finding::Uncertain(reason)=>{t.byte(2);t.byte(match reason{
                Uncertainty::NoRule=>0,Uncertainty::MissingReference=>1,
                Uncertainty::Overflow=>2,Uncertainty::DivisionByZero=>3,
                Uncertainty::NonIntegralDivision=>4,
            });}
        }
        match trace.rule_digest{Some(d)=>{t.byte(1);t.hash(d);}None=>t.byte(0)}
        t.count(trace.references.len());
        for r in &trace.references{
            t.field(&r.field);
            match (&r.value,&r.evidence){
                (Some(v),Some(link))=>{t.byte(1);t.int(*v);t.text(&link.source_id);t.hash(link.source_digest);}
                _=>t.byte(0),
            }
        }
    }
    t.end()
}

/// Exact fact-to-evidence mapping is required. Links are supplied by the host,
/// not authenticated or fetched by this library. One source can support many
/// facts; this layer does not infer source independence.
pub struct EvidenceValidator {
    validator: Validator,
    pub(super) links: BTreeMap<Field,EvidenceLink>,
    policy_digest: Fingerprint,
}

impl EvidenceValidator {
    pub fn new(facts:&[Fact],rules:&[Rule],links:&[EvidenceLink])->Result<Self,ReplayError>{
        if links.len()>MAX_FACTS{return Err(ReplayError::InvalidInput(Error::Capacity));}
        let validator=Validator::new(facts,rules).map_err(ReplayError::InvalidInput)?;
        let mut map=BTreeMap::new();
        for link in links{
            if !link.field.valid() || !label(&link.source_id){
                return Err(ReplayError::InvalidInput(Error::InvalidLabel));
            }
            if !validator.facts.contains_key(&link.field){return Err(ReplayError::UnexpectedEvidenceLink);}
            if map.insert(link.field.clone(),link.clone()).is_some(){return Err(ReplayError::DuplicateEvidenceLink);}
        }
        if map.len()!=validator.facts.len(){return Err(ReplayError::MissingEvidenceLink);}
        let policy_digest=policy_hash(&validator,&map);
        Ok(Self{validator,links:map,policy_digest})
    }
    pub fn policy_digest(&self)->Fingerprint{self.policy_digest}
    pub fn evaluate(&self,claims:&[Claim])->Result<EvidenceReceipt,ReplayError>{
        let report=self.validator.evaluate(claims).map_err(ReplayError::InvalidInput)?;
        let traces=claims.iter().map(|c|{
            let rule=self.validator.rules.get(&c.field);
            let mut fields=BTreeSet::new();
            if let Some(tokens)=rule{
                for token in tokens{
                    if let Token::Reference(f)=token{fields.insert(f);}
                }
            }
            ClaimTrace{
                id:c.id.clone(),
                rule_digest:rule.map(|r|rule_hash(&c.field,r)),
                references:fields.into_iter().map(|f|ReferenceTrace{
                    field:f.clone(),value:self.validator.facts.get(f).copied(),
                    evidence:self.links.get(f).cloned(),
                }).collect(),
            }
        }).collect::<Vec<_>>();
        let claim_digest=claim_hash(claims);
        let receipt_digest=receipt_hash(self.policy_digest,claim_digest,&report,&traces);
        Ok(EvidenceReceipt{policy_digest:self.policy_digest,claim_digest,report,traces,receipt_digest})
    }
    /// Recompute under the exact policy and ordered claims; compare all fields.
    /// The caller must independently retain the expected receipt/digest.
    pub fn replay(&self,claims:&[Claim],expected:&EvidenceReceipt)->Result<(),ReplayError>{
        if self.evaluate(claims)? != *expected{return Err(ReplayError::ReceiptMismatch);}
        Ok(())
    }
}

/// Expected outcome is a host-provided fixture label, not an estimate of truth.
pub struct EvaluationCase {
    pub id:String,
    pub claims:Vec<Claim>,
    pub expected:Disposition,
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct EvaluationMetrics {
    pub expected_pass_actual_pass:usize,
    pub expected_hold_actual_hold:usize,
    pub false_pass:usize,
    pub false_hold:usize,
    /// Invalid inputs are counted separately, not hidden among correct holds.
    pub invalid_expected_pass:usize,
    pub invalid_expected_hold:usize,
}
impl EvaluationMetrics {
    pub fn total(&self)->usize{
        self.expected_pass_actual_pass+self.expected_hold_actual_hold+self.false_pass+self.false_hold
            +self.invalid_expected_pass+self.invalid_expected_hold
    }
    pub fn correct(&self)->usize{self.expected_pass_actual_pass+self.expected_hold_actual_hold}
}

/// Fixed-policy batch-level confusion counts; no calibrated probabilities.
/// Duplicate case IDs and an empty corpus are rejected.
pub fn evaluate_corpus(v:&EvidenceValidator,cases:&[EvaluationCase])->Result<EvaluationMetrics,ReplayError>{
    if cases.is_empty(){return Err(ReplayError::EmptyCorpus);}
    if cases.len()>MAX_CASES{return Err(ReplayError::InvalidInput(Error::Capacity));}
    let mut ids=BTreeSet::new();
    let mut m=EvaluationMetrics::default();
    for c in cases{
        if !label(&c.id){return Err(ReplayError::InvalidInput(Error::InvalidLabel));}
        if !ids.insert(c.id.as_str()){return Err(ReplayError::DuplicateCase);}
        match (c.expected,v.validator.evaluate(&c.claims)){
            (Disposition::ChecksPassed,Ok(r)) if r.disposition==Disposition::ChecksPassed=>m.expected_pass_actual_pass+=1,
            (Disposition::HoldForReview,Ok(r)) if r.disposition==Disposition::HoldForReview=>m.expected_hold_actual_hold+=1,
            (Disposition::HoldForReview,Ok(_))=>m.false_pass+=1,
            (Disposition::ChecksPassed,Ok(_))=>m.false_hold+=1,
            (Disposition::ChecksPassed,Err(_))=>m.invalid_expected_pass+=1,
            (Disposition::HoldForReview,Err(_))=>m.invalid_expected_hold+=1,
        }
    }
    Ok(m)
}
