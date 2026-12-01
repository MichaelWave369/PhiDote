//! Conservative evidence grouping over host-reviewed declared source ancestry.
//! Corroboration is conditional on provenance accuracy, not proof of truth.
use super::{Field,label};
use crate::Fingerprint;
use std::collections::{BTreeMap,BTreeSet};

pub const MAX_SOURCES: usize = 1024;
pub const MAX_PARENTS: usize = 16;
pub const MAX_OBSERVATIONS: usize = 1024;

#[derive(Clone,Debug,PartialEq,Eq)]
pub enum Origin {
    /// A host-reviewed origin with an explicitly assigned correlation domain.
    ReviewedRoot { domain: String },
    /// No reviewed origin available. Cannot count as independent support.
    UnknownRoot,
    /// Derivation from one or more explicitly registered sources.
    Derived { parents: Vec<String> },
}
#[derive(Clone,Debug)]
pub struct Source {
    pub id: String,
    pub digest: Fingerprint,
    pub origin: Origin,
}
#[derive(Clone,Debug)]
pub struct Observation {
    pub id: String,
    pub source_id: String,
    pub field: Field,
    pub value: i64,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {
    Capacity,
    InvalidLabel,
    DuplicateSource,
    UnknownParent,
    DuplicateParent,
    InvalidOrigin,
    Cycle,
    UnknownSource,
    DuplicateObservation,
    InvalidThreshold,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct GroupFinding {
    /// Deterministic component ID: lexicographically smallest source ID.
    pub group_id: String,
    pub reviewed: bool,
    pub supports: bool,
    pub contradicts: bool,
    pub observation_ids: Vec<String>,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Disposition { CorroboratedUnderDeclaredLineage, HoldForReview }
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Report {
    pub disposition: Disposition,
    pub matching_observations: usize,
    pub reviewed_support_groups: usize,
    pub contradiction_groups: usize,
    pub unresolved_groups: usize,
    pub groups: Vec<GroupFinding>,
}

struct UnionFind { parent:Vec<usize>, size:Vec<usize> }
impl UnionFind {
    fn new(n:usize)->Self { Self{parent:(0..n).collect(),size:vec![1;n]} }
    fn root(&mut self,mut i:usize)->usize {
        while self.parent[i]!=i {
            self.parent[i]=self.parent[self.parent[i]];
            i=self.parent[i];
        }
        i
    }
    fn join(&mut self,a:usize,b:usize){
        let(mut a,mut b)=(self.root(a),self.root(b));
        if a==b{return;}
        if self.size[a]<self.size[b]{std::mem::swap(&mut a,&mut b);}
        self.parent[b]=a;self.size[a]+=self.size[b];
    }
}
#[derive(Clone)]
struct Membership { group:String, reviewed:bool }

/// Immutable snapshot of a bounded, acyclic declared provenance graph.
pub struct Lineage { membership:BTreeMap<String,Membership> }

impl Lineage {
    pub fn new(sources:&[Source])->Result<Self,Error>{
        if sources.len()>MAX_SOURCES{return Err(Error::Capacity);}
        let mut ids=BTreeMap::new();
        for (i,s) in sources.iter().enumerate(){
            if !label(&s.id){return Err(Error::InvalidLabel);}
            if ids.insert(s.id.as_str(),i).is_some(){return Err(Error::DuplicateSource);}
        }
        let n=sources.len();
        let mut union=UnionFind::new(n);
        let mut children=vec![Vec::new();n];
        let mut indegree=vec![0usize;n];
        let mut digests=BTreeMap::new();
        let mut domains=BTreeMap::new();
        for (i,s) in sources.iter().enumerate(){
            if let Some(other)=digests.insert(s.digest.0,i){union.join(i,other);}
            match &s.origin{
                Origin::ReviewedRoot{domain}=>{
                    if !label(domain){return Err(Error::InvalidLabel);}
                    if let Some(other)=domains.insert(domain.as_str(),i){union.join(i,other);}
                }
                Origin::UnknownRoot=>{}
                Origin::Derived{parents}=>{
                    if parents.is_empty(){return Err(Error::InvalidOrigin);}
                    if parents.len()>MAX_PARENTS{return Err(Error::Capacity);}
                    let mut seen=BTreeSet::new();
                    for parent in parents{
                        if !label(parent){return Err(Error::InvalidLabel);}
                        if !seen.insert(parent.as_str()){return Err(Error::DuplicateParent);}
                        let p=*ids.get(parent.as_str()).ok_or(Error::UnknownParent)?;
                        children[p].push(i);indegree[i]+=1;
                        union.join(i,p);
                    }
                }
            }
        }
        // Iterative topological check; aliases/domain edges are correlations,
        // not directed ancestry and do not participate in cycle detection.
        let mut ready=(0..n).filter(|&i|indegree[i]==0).collect::<Vec<_>>();
        let mut visited=0;
        while let Some(p)=ready.pop(){
            visited+=1;
            for &c in &children[p]{
                indegree[c]-=1;
                if indegree[c]==0{ready.push(c);}
            }
        }
        if visited!=n{return Err(Error::Cycle);}
        let mut components:BTreeMap<usize,(String,bool,bool)>=BTreeMap::new();
        for (i,s) in sources.iter().enumerate(){
            let root=union.root(i);
            let entry=components.entry(root).or_insert_with(||(s.id.clone(),false,false));
            if s.id<entry.0{entry.0=s.id.clone();}
            match &s.origin{
                Origin::ReviewedRoot{..}=>entry.1=true,
                Origin::UnknownRoot=>entry.2=true,
                Origin::Derived{..}=>{}
            }
        }
        let membership=sources.iter().enumerate().map(|(i,s)|{
            let (group,has_reviewed,has_unknown)=&components[&union.root(i)];
            (s.id.clone(),Membership{group:group.clone(),reviewed:*has_reviewed && !*has_unknown})
        }).collect();
        Ok(Self{membership})
    }

    /// Compare observations against one exact scoped field and candidate value.
    /// All observations are validated, even those outside the requested field.
    /// A component contributes at most one reviewed support group. Any
    /// contradiction or unresolved relevant group holds the result for review.
    pub fn assess(&self,field:&Field,candidate:i64,observations:&[Observation],minimum:usize)->Result<Report,Error>{
        if minimum<2 || minimum>MAX_SOURCES{return Err(Error::InvalidThreshold);}
        if !field.valid(){return Err(Error::InvalidLabel);}
        if observations.len()>MAX_OBSERVATIONS{return Err(Error::Capacity);}
        let mut seen=BTreeSet::new();
        let mut groups:BTreeMap<String,GroupFinding>=BTreeMap::new();
        let mut matching=0;
        for observation in observations{
            if !label(&observation.id)||!label(&observation.source_id)||!observation.field.valid(){
                return Err(Error::InvalidLabel);
            }
            if !seen.insert(observation.id.as_str()){return Err(Error::DuplicateObservation);}
            let member=self.membership.get(&observation.source_id).ok_or(Error::UnknownSource)?;
            if &observation.field!=field{continue;}
            matching+=1;
            let g=groups.entry(member.group.clone()).or_insert_with(||GroupFinding{
                group_id:member.group.clone(),reviewed:member.reviewed,supports:false,
                contradicts:false,observation_ids:Vec::new(),
            });
            if observation.value==candidate{g.supports=true;}else{g.contradicts=true;}
            g.observation_ids.push(observation.id.clone());
        }
        let mut groups=groups.into_values().collect::<Vec<_>>();
        for g in &mut groups{g.observation_ids.sort();}
        let reviewed_support_groups=groups.iter().filter(|g|g.reviewed&&g.supports&&!g.contradicts).count();
        let contradiction_groups=groups.iter().filter(|g|g.contradicts).count();
        let unresolved_groups=groups.iter().filter(|g|!g.reviewed).count();
        let disposition=if reviewed_support_groups>=minimum && contradiction_groups==0 && unresolved_groups==0{
            Disposition::CorroboratedUnderDeclaredLineage
        }else{Disposition::HoldForReview};
        Ok(Report{disposition,matching_observations:matching,reviewed_support_groups,contradiction_groups,unresolved_groups,groups})
    }
}
