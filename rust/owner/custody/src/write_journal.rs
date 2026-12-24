// SPDX-License-Identifier: MIT
//! Pure state machine for operator-enrolled Classic Large publication.
//! Not wired to the server. Filesystem/DB observations must come from the
//! admitted owner while it holds both volume leases and the publication lock.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
}

pub type Oid = [u8; 20];
pub type Digest = [u8; 32];
pub type Operation = [u8; 16];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Enrollment {
    pub grant: Digest, // digest of the complete operator grant, including slug
    pub initial_census: Digest, // from the authenticated enrollment snapshot
    pub repository: FileId,
    pub database: FileId,
    pub ref_parent: FileId,
    pub journal: FileId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefWitness {
    pub oid: Oid,
    pub id: FileId,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Intent {
    enrollment: Enrollment,
    operation: Operation,
    actor: Digest, // scoped principal identity digest, never the secret
    old: RefWitness,
    staged: RefWitness,
    previous_terminal: Option<Digest>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Terminal {
    Published {
        intent_digest: Digest,
        published: RefWitness,
        census_digest: Digest,
    },
    Aborted {
        intent_digest: Digest,
        unchanged: RefWitness,
        census_digest: Digest,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Journal {
    Empty,
    IntentOnly,
    Ended { intent: Intent, terminal: Terminal },
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ColdObservation {
    pub enrollment: Enrollment,
    pub current: RefWitness,
    pub staged_ref_absent: bool,
    pub census_digest: Digest,
    pub graph_verified: bool,
    pub no_pending_pr: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ColdDecision {
    Pristine,
    VerifiedPublished,
    VerifiedAborted,
    Blocked,
}

fn nonzero<const N: usize>(data: &[u8; N]) -> bool {
    data.iter().any(|b| *b != 0)
}
fn valid_id(id: FileId) -> bool {
    id.ino != 0
}
impl Enrollment {
    fn valid(self) -> bool {
        let ids = [self.repository, self.database, self.ref_parent, self.journal];
        nonzero(&self.grant) && nonzero(&self.initial_census)
            && ids.iter().enumerate().all(|(i, id)| valid_id(*id) && !ids[..i].contains(id))
            && self.repository.dev == self.ref_parent.dev
    }
}
impl RefWitness {
    fn valid(self, parent: FileId) -> bool {
        valid_id(self.id) && self.id.dev == parent.dev && nonzero(&self.oid) && self.mtime_nsec < 1_000_000_000
    }
}
impl Intent {
    /// This does not authorize or mutate. The caller must independently verify
    /// ACL, exact live old/staged files, and graph FF under the publication gate.
    pub fn new(
        enrollment: Enrollment, operation: Operation, actor: Digest, old: RefWitness,
        staged: RefWitness, previous_terminal: Option<Digest>,
    ) -> Option<Self> {
        (enrollment.valid() && nonzero(&operation) && nonzero(&actor)
            && old.valid(enrollment.ref_parent) && staged.valid(enrollment.ref_parent)
            && old.oid != staged.oid && old.id != staged.id
            && previous_terminal.is_none_or(|d| nonzero(&d)))
            .then_some(Self { enrollment, operation, actor, old, staged, previous_terminal })
    }

    /// Canonical encoding for the existing SHA-256 provider and on-disk parser.
    /// No credentials; IDs fixed width; prior-terminal digest creates an explicit chain.
    pub fn canonical(self) -> Vec<u8> {
        let mut b = b"RATTLE-CLASSIC-INTENT-V1\0".to_vec();
        b.extend(self.enrollment.grant);
        b.extend(self.enrollment.initial_census);
        for id in [self.enrollment.repository, self.enrollment.database, self.enrollment.ref_parent, self.enrollment.journal] {
            put_id(&mut b, id);
        }
        b.extend(self.operation);
        b.extend(self.actor);
        put_ref(&mut b, self.old);
        put_ref(&mut b, self.staged);
        match self.previous_terminal {
            None => b.extend([0; 33]),
            Some(d) => { b.push(1); b.extend(d); }
        }
        b
    }

    pub fn operation(self) -> Operation { self.operation }
    pub fn previous_terminal(self) -> Option<Digest> { self.previous_terminal }
    pub fn old_oid(self) -> Oid { self.old.oid }

    pub fn parse(raw: &[u8]) -> Option<Self> {
        let mut t = Tape(raw.strip_prefix(b"RATTLE-CLASSIC-INTENT-V1\0")?);
        let enrollment = Enrollment {
            grant: t.take()?, initial_census: t.take()?, repository: t.id()?, database: t.id()?, ref_parent: t.id()?, journal: t.id()?,
        };
        let operation = t.take()?;
        let actor = t.take()?;
        let old = t.reference()?;
        let staged = t.reference()?;
        let tag = t.take::<1>()?[0];
        let tail = t.take::<32>()?;
        let previous_terminal = match tag {
            0 if !nonzero(&tail) => None,
            1 if nonzero(&tail) => Some(tail),
            _ => return None,
        };
        if !t.0.is_empty() { return None; }
        Self::new(enrollment, operation, actor, old, staged, previous_terminal)
    }
}
struct Tape<'a>(&'a [u8]);
impl Tape<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8;N]> {
        let (part, rest) = self.0.split_at_checked(N)?;
        self.0 = rest;
        part.try_into().ok()
    }
    fn id(&mut self) -> Option<FileId> {
        Some(FileId { dev: u64::from_be_bytes(self.take()?), ino: u64::from_be_bytes(self.take()?) })
    }
    fn reference(&mut self) -> Option<RefWitness> {
        Some(RefWitness { oid: self.take()?, id: self.id()?, mtime_sec: i64::from_be_bytes(self.take()?),
                          mtime_nsec: u32::from_be_bytes(self.take()?) })
    }
}
fn put_id(out: &mut Vec<u8>, id: FileId) {
    out.extend(id.dev.to_be_bytes());
    out.extend(id.ino.to_be_bytes());
}
fn put_ref(out: &mut Vec<u8>, rf: RefWitness) {
    out.extend(rf.oid);
    put_id(out, rf.id);
    out.extend(rf.mtime_sec.to_be_bytes());
    out.extend(rf.mtime_nsec.to_be_bytes());
}
impl Terminal {
    /// Persist only with EXCL+sync on the authenticated journal FD; unsupported
    /// history/retention policies must not delete or overwrite terminal records.
    pub fn canonical(self) -> Vec<u8> {
        let mut b = b"RATTLE-CLASSIC-TERMINAL-V1\0".to_vec();
        let (tag, digest, witness, census) = match self {
            Self::Published { intent_digest, published, census_digest } => (1, intent_digest, published, census_digest),
            Self::Aborted { intent_digest, unchanged, census_digest } => (2, intent_digest, unchanged, census_digest),
        };
        b.push(tag);
        b.extend(digest);
        put_ref(&mut b, witness);
        b.extend(census);
        b
    }
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let mut t = Tape(raw.strip_prefix(b"RATTLE-CLASSIC-TERMINAL-V1\0")?);
        let tag = t.take::<1>()?[0];
        let intent_digest = t.take()?;
        let reference = t.reference()?;
        let census_digest = t.take()?;
        if !t.0.is_empty() || !nonzero(&intent_digest) || !nonzero(&census_digest)
            || !nonzero(&reference.oid) || !valid_id(reference.id) || reference.mtime_nsec >= 1_000_000_000 {
            return None;
        }
        match tag {
            1 => Some(Self::Published { intent_digest, published: reference, census_digest }),
            2 => Some(Self::Aborted { intent_digest, unchanged: reference, census_digest }),
            _ => None,
        }
    }
}

/// Caller obtains `baseline` from authenticated enrollment or the independently
/// verified preceding terminal. `expected_previous` links this record to that head.
/// In particular, a landed ref without an exact terminal never becomes permission.
pub fn verify_cold(
    journal: Journal, baseline: RefWitness, expected_previous: Option<Digest>, observed: ColdObservation,
    digest: impl Fn(&[u8]) -> Digest,
) -> ColdDecision {
    use ColdDecision::*;
    if !observed.enrollment.valid() || !observed.current.valid(observed.enrollment.ref_parent)
        || !baseline.valid(observed.enrollment.ref_parent)
        || !observed.staged_ref_absent || !observed.graph_verified || !observed.no_pending_pr
        || !nonzero(&observed.census_digest) || expected_previous.is_some_and(|d| !nonzero(&d)) {
        return Blocked;
    }
    let Journal::Ended { intent, terminal } = journal else {
        return if journal == Journal::Empty && observed.current == baseline && expected_previous.is_none()
            && observed.census_digest == observed.enrollment.initial_census {
            Pristine
        } else { Blocked };
    };
    if intent.enrollment != observed.enrollment || intent.old != baseline || intent.previous_terminal != expected_previous {
        return Blocked;
    }
    let expected = digest(&intent.canonical());
    if !nonzero(&expected) { return Blocked; }
    match terminal {
        Terminal::Published { intent_digest, published, census_digest }
            if intent_digest == expected && published == intent.staged
                && observed.current == published && observed.census_digest == census_digest => VerifiedPublished,
        Terminal::Aborted { intent_digest, unchanged, census_digest }
            if intent_digest == expected && unchanged == intent.old
                && observed.current == unchanged && observed.census_digest == census_digest => VerifiedAborted,
        _ => Blocked,
    }
}

/// Names have no user-supplied path parts. A real admitted caller must use
/// descriptor-relative EXCL writes for them and size-limited reads. Presence
/// of a terminal without its corresponding intent is corruption.
pub fn record_name(op: Operation, terminal: bool) -> Option<String> {
    use std::fmt::Write as _;
    if !nonzero(&op) { return None; }
    let mut name = String::with_capacity(34);
    for octet in op { write!(name, "{octet:02x}").ok()?; }
    name.push_str(if terminal { ".t" } else { ".i" });
    Some(name)
}

pub fn decode_records(
    op: Operation, intent: Option<&[u8]>, terminal: Option<&[u8]>,
) -> Journal {
    if !nonzero(&op) { return Journal::Invalid; }
    match (intent, terminal) {
        (None, None) => Journal::Empty,
        (Some(input), output) => match (Intent::parse(input), output) {
            (Some(i), None) if i.operation() == op => Journal::IntentOnly,
            (Some(i), Some(o)) if i.operation() == op => match Terminal::parse(o) {
                Some(t) => Journal::Ended { intent:i, terminal:t },
                None => Journal::Invalid,
            },
            _ => Journal::Invalid,
        },
        _ => Journal::Invalid,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedHead {
    pub reference: RefWitness,
    pub terminal_digest: Option<Digest>,
}

// Bound number early; caller rejects extra filenames and duplicate entries.
// Ordered records come from the authentic, independently pinned journal.
pub const MAX_RECORDS: usize = 256;

/// Verify a complete ordered chain, not just the requested operation. An
/// unrelated partial intent blocks all new writes. A production caller must
/// also verify real graph/custody and current ACL under the admitted locks.
pub fn verify_chain(
    initial: RefWitness, records: &[Journal], observed: ColdObservation,
    digest: impl Fn(&[u8]) -> Digest,
) -> Option<VerifiedHead> {
    if records.len() > MAX_RECORDS { return None; }
    if records.is_empty() {
        return (verify_cold(Journal::Empty,initial,None,observed,&digest) == ColdDecision::Pristine)
            .then_some(VerifiedHead{reference:initial, terminal_digest:None});
    }
    let mut previous = None;
    let mut tip = initial;
    let mut seen = std::collections::BTreeSet::new();
    for (index, current) in records.iter().copied().enumerate() {
        let Journal::Ended {intent,terminal} = current else { return None; };
        if !seen.insert(intent.operation()) { return None; }
        let (reference,census_digest)=match terminal {
            Terminal::Published{published,census_digest,..} => (published,census_digest),
            Terminal::Aborted{unchanged,census_digest,..} => (unchanged,census_digest),
        };
        let row = if index + 1 == records.len() { observed } else {
            // Terminal is historical; only the last row can be compared to
            // today’s physical ref and census. Validate prior bindings/chain.
            ColdObservation { current:reference, census_digest, ..observed }
        };
        let result=verify_cold(current,tip,previous,row,&digest);
        if !matches!(result, ColdDecision::VerifiedPublished|ColdDecision::VerifiedAborted) { return None; }
        let next=digest(&terminal.canonical());
        if !nonzero(&next) { return None; }
        previous=Some(next);
        tip=reference;
    }
    Some(VerifiedHead{reference:tip,terminal_digest:previous})
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetryRequest {
    pub operation: Operation,
    pub actor: Digest,
    pub old: Oid,
    pub desired: Oid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryDecision {
    ReturnAlreadyPublished,
    ReturnAlreadyAborted,
    Refuse,
}

/// A retry may report the previously verified result, never authorize a push.
/// Current auth must be rechecked by the caller under the admitted DB fence.
/// Unknown operation IDs and pending/non-current terminals are not retries.
pub fn verify_retry(
    request: RetryRequest, journal: Journal, baseline: RefWitness, previous: Option<Digest>,
    observed: ColdObservation, digest: impl Fn(&[u8]) -> Digest,
) -> RetryDecision {
    use RetryDecision::*;
    let Journal::Ended { intent, .. } = journal else { return Refuse; };
    if request.operation != intent.operation || request.actor != intent.actor
        || request.old != intent.old.oid || request.desired != intent.staged.oid {
        return Refuse;
    }
    match verify_cold(journal, baseline, previous, observed, digest) {
        ColdDecision::VerifiedPublished => ReturnAlreadyPublished,
        ColdDecision::VerifiedAborted => ReturnAlreadyAborted,
        _ => Refuse,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn file(ino: u64) -> FileId { FileId { dev: 5, ino } }
    fn reference(ino: u64, oid: u8) -> RefWitness {
        RefWitness { id: file(ino), oid: [oid; 20], mtime_sec: 1, mtime_nsec: 2 }
    }
    fn enrollment() -> Enrollment {
        Enrollment { grant: [8; 32], initial_census: [9;32], repository: file(1), database: file(2), ref_parent: file(3), journal: file(4) }
    }
    fn observed(current: RefWitness) -> ColdObservation {
        ColdObservation { enrollment: enrollment(), current, staged_ref_absent: true, census_digest: [9; 32],
                          graph_verified: true, no_pending_pr: true }
    }
    // Test wiring only, deliberately not a cryptographic digest.
    fn synthetic_digest(bytes: &[u8]) -> Digest {
        let mut out = [0u8; 32];
        for (i, b) in bytes.iter().enumerate() { out[i % 32] = out[i % 32].wrapping_add(*b); }
        out
    }
    #[test] fn exact_restart_and_uncertain_denials() {
        let old = reference(11, 1);
        let new = reference(12, 2);
        let intent = Intent::new(enrollment(), [1;16], [2;32], old, new, None).unwrap();
        let term = Terminal::Published { intent_digest: synthetic_digest(&intent.canonical()), published: new, census_digest: [9;32] };
        let ended = Journal::Ended { intent, terminal: term };
        assert_eq!(verify_cold(Journal::Empty, old, None, observed(old), synthetic_digest), ColdDecision::Pristine);
        assert_eq!(verify_cold(ended, old, None, observed(new), synthetic_digest), ColdDecision::VerifiedPublished);
        let wrong_census = ColdObservation{census_digest:[7;32],..observed(old)};
        assert_eq!(verify_cold(Journal::Empty, old, None, wrong_census, synthetic_digest), ColdDecision::Blocked);
        for obs in [observed(old), observed(reference(13, 2)),
                    ColdObservation{staged_ref_absent:false,..observed(new)},
                    ColdObservation{graph_verified:false,..observed(new)},
                    ColdObservation{no_pending_pr:false,..observed(new)},
                    ColdObservation{census_digest:[7;32],..observed(new)},
                    ColdObservation{enrollment:Enrollment{grant:[7;32],..enrollment()},..observed(new)}] {
            assert_eq!(verify_cold(ended, old, None, obs, synthetic_digest), ColdDecision::Blocked);
        }
        for state in [Journal::Empty, Journal::IntentOnly, Journal::Invalid] {
            assert_eq!(verify_cold(state, old, None, observed(new), synthetic_digest), ColdDecision::Blocked);
        }
    }
    #[test] fn exact_aborted_and_chain_binding() {
        let old = reference(11, 1);
        let new = reference(12, 2);
        let prior = [3;32];
        let intent = Intent::new(enrollment(), [1;16], [2;32], old, new, Some(prior)).unwrap();
        let term = Terminal::Aborted { intent_digest: synthetic_digest(&intent.canonical()), unchanged: old, census_digest: [9;32] };
        let ended = Journal::Ended { intent, terminal: term };
        assert_eq!(verify_cold(ended, old, Some(prior), observed(old), synthetic_digest), ColdDecision::VerifiedAborted);
        assert_eq!(verify_cold(ended, old, None, observed(old), synthetic_digest), ColdDecision::Blocked);
        assert_eq!(verify_cold(ended, old, Some(prior), observed(new), synthetic_digest), ColdDecision::Blocked);
        assert_eq!(verify_cold(Journal::Empty, old, Some(prior), observed(old), synthetic_digest), ColdDecision::Blocked);
    }
    #[test] fn exact_file_encoding_and_retry_no_mutation() {
        let old = reference(11, 1);
        let new = reference(12, 2);
        let intent = Intent::new(enrollment(), [1;16], [2;32], old, new, None).unwrap();
        let blob=intent.canonical();
        assert_eq!(Intent::parse(&blob), Some(intent));
        for n in 0..blob.len() { assert_eq!(Intent::parse(&blob[..n]), None); }
        let mut trailing=blob.clone();trailing.push(0);assert_eq!(Intent::parse(&trailing), None);
        let mut invalid=blob.clone();let last=invalid.len()-1;invalid[last]=1;assert_eq!(Intent::parse(&invalid), None);
        let terminal=Terminal::Published{intent_digest:synthetic_digest(&blob),published:new,census_digest:[9;32]};
        let result=terminal.canonical();
        assert_eq!(Terminal::parse(&result), Some(terminal));
        for n in 0..result.len() { assert_eq!(Terminal::parse(&result[..n]), None); }
        let journal=Journal::Ended{intent,terminal};
        let id=intent.operation();
        assert_eq!(decode_records(id,Some(&blob),Some(&result)),journal);
        assert_eq!(decode_records(id,Some(&blob),None),Journal::IntentOnly);
        assert_eq!(decode_records(id,None,Some(&result)),Journal::Invalid);
        assert_eq!(decode_records([3;16],Some(&blob),Some(&result)),Journal::Invalid);
        assert_eq!(record_name(id, false).unwrap(), "01010101010101010101010101010101.i");
        assert_eq!(record_name(id, true).unwrap(), "01010101010101010101010101010101.t");
        assert!(record_name([0;16], true).is_none());
        let call=RetryRequest{operation:[1;16],actor:[2;32],old:old.oid,desired:new.oid};
        assert_eq!(verify_retry(call,journal,old,None,observed(new),synthetic_digest),RetryDecision::ReturnAlreadyPublished);
        for bad in [RetryRequest{actor:[3;32],..call},RetryRequest{operation:[3;16],..call},
                    RetryRequest{old:[3;20],..call},RetryRequest{desired:[3;20],..call}] {
            assert_eq!(verify_retry(bad,journal,old,None,observed(new),synthetic_digest),RetryDecision::Refuse);
        }
        assert_eq!(verify_retry(call,Journal::IntentOnly,old,None,observed(new),synthetic_digest),RetryDecision::Refuse);
        assert_eq!(verify_retry(call,journal,old,None,observed(old),synthetic_digest),RetryDecision::Refuse);
    }
    #[test] fn complete_chain_blocks_hidden_pending_operations() {
        let a=reference(11,1); let b=reference(12,2); let c=reference(13,3);
        let i1=Intent::new(enrollment(),[1;16],[1;32],a,b,None).unwrap();
        let t1=Terminal::Published{intent_digest:synthetic_digest(&i1.canonical()),published:b,census_digest:[7;32]};
        let old=Journal::Ended{intent:i1,terminal:t1};
        let previous=Some(synthetic_digest(&t1.canonical()));
        let i2=Intent::new(enrollment(),[2;16],[1;32],b,c,previous).unwrap();
        let t2=Terminal::Published{intent_digest:synthetic_digest(&i2.canonical()),published:c,census_digest:[9;32]};
        let head=Journal::Ended{intent:i2,terminal:t2};
        assert_eq!(verify_chain(a,&[old,head],observed(c),synthetic_digest),
            Some(VerifiedHead{reference:c,terminal_digest:Some(synthetic_digest(&t2.canonical()))}));
        for bad in [vec![old,Journal::IntentOnly],vec![head,old],vec![head],vec![old,head,old]] {
            assert!(verify_chain(a,&bad,observed(c),synthetic_digest).is_none());
        }
    }
    #[test] fn invalid_enrollment_and_refs_rejected() {
        let old=reference(11, 1);
        let new=reference(12, 2);
        assert!(Intent::new(enrollment(), [0;16], [2;32], old, new, None).is_none());
        assert!(Intent::new(enrollment(), [1;16], [0;32], old, new, None).is_none());
        assert!(Intent::new(enrollment(), [1;16], [2;32], old, old, None).is_none());
        assert!(Intent::new(Enrollment{database:file(1),..enrollment()}, [1;16], [2;32], old, new, None).is_none());
        assert!(Intent::new(enrollment(), [1;16], [2;32], old,
             RefWitness{id:FileId{dev:9,ino:12},..new}, None).is_none());
    }
}
