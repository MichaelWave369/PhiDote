//! Mission 04A: deterministic bounded checks of structured integer claims.
//! A successful check means consistency with the supplied reference facts,
//! not empirical truth, source independence, or authorization to admit data.
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_CLAIMS: usize = 256;
pub const MAX_FACTS: usize = 1024;
pub const MAX_TOKENS: usize = 128;
pub const MAX_LABEL_BYTES: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Field {
    pub context: String,
    pub subject: String,
    pub property: String,
    pub unit: String,
}

fn label(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_LABEL_BYTES
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b,b'.'|b'_'|b'-'|b':'))
}
impl Field {
    fn valid(&self) -> bool {
        [&self.context,&self.subject,&self.property,&self.unit].iter().all(|s| label(s))
    }
}

/// Host-controlled reference facts. Do not populate these from the claims
/// under review. The library cannot establish their correctness.
#[derive(Clone, Debug)]
pub struct Fact {
    pub field: Field,
    pub value: i64,
}

/// Postfix expressions, no scripts, floating point, loops or external I/O.
#[derive(Clone, Debug)]
pub enum Token {
    Integer(i64),
    Reference(Field),
    Add,
    Subtract,
    Multiply,
    DivideExact,
}

#[derive(Clone, Debug)]
pub struct Claim {
    pub id: String,
    pub field: Field,
    pub asserted: i64,
}

/// Rules are trusted host configuration, never supplied by the claimant.
/// Every rule must use at least one reference fact. The host owns the
/// dimensional meaning of arithmetic and the mapping to the target field.
#[derive(Clone, Debug)]
pub struct Rule {
    pub target: Field,
    pub expression: Vec<Token>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Capacity,
    InvalidLabel,
    DuplicateFact,
    DuplicateRule,
    DuplicateClaim,
    InvalidExpression,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Uncertainty {
    NoRule,
    MissingReference,
    Overflow,
    DivisionByZero,
    NonIntegralDivision,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    Consistent { computed: i64 },
    Inconsistent { computed: i64 },
    Uncertain(Uncertainty),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimReport {
    pub id: String,
    pub finding: Finding,
    /// Distinct asserted values for the same exact scoped field.
    /// Neither assertion is automatically chosen as true.
    pub conflicts: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    ChecksPassed,
    HoldForReview,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub disposition: Disposition,
    pub claims: Vec<ClaimReport>,
}

/// Trusted policy with bounded reference/rule maps.
pub struct Validator {
    facts: BTreeMap<Field,i64>,
    rules: BTreeMap<Field,Vec<Token>>,
}

fn validate_expression(tokens: &[Token]) -> Result<(),Error> {
    if tokens.len() > MAX_TOKENS { return Err(Error::Capacity); }
    let mut depth = 0usize;
    let mut reference = false;
    for token in tokens {
        match token {
            Token::Integer(_) => depth += 1,
            Token::Reference(field) => {
                if !field.valid() { return Err(Error::InvalidLabel); }
                depth += 1; reference = true;
            }
            _ => {
                if depth < 2 { return Err(Error::InvalidExpression); }
                depth -= 1;
            }
        }
    }
    if depth != 1 || !reference { return Err(Error::InvalidExpression); }
    Ok(())
}

impl Validator {
    pub fn new(facts: &[Fact], rules: &[Rule]) -> Result<Self,Error> {
        if facts.len() > MAX_FACTS || rules.len() > MAX_CLAIMS { return Err(Error::Capacity); }
        let mut reference = BTreeMap::new();
        for fact in facts {
            if !fact.field.valid() { return Err(Error::InvalidLabel); }
            if reference.insert(fact.field.clone(),fact.value).is_some() { return Err(Error::DuplicateFact); }
        }
        let mut expressions = BTreeMap::new();
        for rule in rules {
            if !rule.target.valid() { return Err(Error::InvalidLabel); }
            validate_expression(&rule.expression)?;
            if expressions.insert(rule.target.clone(),rule.expression.clone()).is_some() { return Err(Error::DuplicateRule); }
        }
        Ok(Self{facts:reference,rules:expressions})
    }

    fn compute(&self, tokens: &[Token]) -> Result<i64,Uncertainty> {
        // Structural validity is established at construction; only bounded
        // arithmetic/reference failures remain. No claim values enter the stack.
        let mut stack = Vec::with_capacity(tokens.len());
        for token in tokens {
            match token {
                Token::Integer(v) => stack.push(*v),
                Token::Reference(field) => stack.push(*self.facts.get(field).ok_or(Uncertainty::MissingReference)?),
                operator => {
                    let b = stack.pop().expect("validated expression");
                    let a = stack.pop().expect("validated expression");
                    let value = match operator {
                        Token::Add => a.checked_add(b),
                        Token::Subtract => a.checked_sub(b),
                        Token::Multiply => a.checked_mul(b),
                        Token::DivideExact => {
                            if b == 0 { return Err(Uncertainty::DivisionByZero); }
                            let remainder = a.checked_rem(b).ok_or(Uncertainty::Overflow)?;
                            if remainder != 0 { return Err(Uncertainty::NonIntegralDivision); }
                            a.checked_div(b)
                        }
                        _ => unreachable!("operand handled above"),
                    }.ok_or(Uncertainty::Overflow)?;
                    stack.push(value);
                }
            }
        }
        Ok(stack.pop().expect("validated expression"))
    }

    /// One deterministic report in claim input order. Empty batches cannot
    /// pass. Contradictions or unknowns always require review.
    pub fn evaluate(&self, claims: &[Claim]) -> Result<Report,Error> {
        if claims.len() > MAX_CLAIMS { return Err(Error::Capacity); }
        let mut ids = BTreeSet::new();
        let mut first = BTreeMap::new();
        let mut conflicts = BTreeSet::new();
        for claim in claims {
            if !label(&claim.id) || !claim.field.valid() { return Err(Error::InvalidLabel); }
            if !ids.insert(claim.id.as_str()) { return Err(Error::DuplicateClaim); }
            if let Some(value) = first.insert(&claim.field,claim.asserted) {
                if value != claim.asserted { conflicts.insert(&claim.field); }
            }
        }
        let mut passed = !claims.is_empty();
        let mut reports = Vec::with_capacity(claims.len());
        for claim in claims {
            let finding = match self.rules.get(&claim.field) {
                None => Finding::Uncertain(Uncertainty::NoRule),
                Some(rule) => match self.compute(rule) {
                    Ok(computed) if computed == claim.asserted => Finding::Consistent{computed},
                    Ok(computed) => Finding::Inconsistent{computed},
                    Err(reason) => Finding::Uncertain(reason),
                }
            };
            let conflict = conflicts.contains(&claim.field);
            if conflict || !matches!(finding,Finding::Consistent{..}) { passed = false; }
            reports.push(ClaimReport{id:claim.id.clone(),finding,conflicts:conflict});
        }
        Ok(Report{disposition:if passed {Disposition::ChecksPassed}else{Disposition::HoldForReview},claims:reports})
    }
}

mod evidence;
pub use evidence::{EvidenceLink, EvidenceValidator, EvidenceReceipt, ClaimTrace, ReferenceTrace, ReplayError, EvaluationCase, EvaluationMetrics, evaluate_corpus, MAX_CASES};

pub mod lineage;

pub mod corroboration;
