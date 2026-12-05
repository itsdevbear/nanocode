use std::{
    future::Future,
    ops::Range,
    pin::pin,
    process::ExitCode,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    task::{Context, Poll, Waker},
    time::Duration,
};

use nanocode_credential_pool::{
    Credential, CredentialFuture, Pool, Rotation,
    sim::{self as pool_sim, Mutation as Rule},
};

use crate::{
    executor::Clock,
    rng::{FNV_OFFSET, Rng, fnv},
};

const SLOTS: (u64, u64) = (1, 8);
const OPS: (u64, u64) = (1, 96);
const HELD: Duration = Duration::from_secs(24 * 60 * 60);
const MEMBERS: (u64, u64) = (1, 3);
const STALE: &[u8] = b"stale";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialPoolMutation {
    None,
    CoolKeepsCursor,
    CoolingFirst,
    FailedIssueNotCooled,
    SoleMemberIgnored,
}

impl CredentialPoolMutation {
    const ALL: [Self; 5] = [
        Self::None,
        Self::CoolKeepsCursor,
        Self::CoolingFirst,
        Self::FailedIssueNotCooled,
        Self::SoleMemberIgnored,
    ];

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|mutation| mutation.name() == name)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::CoolKeepsCursor => "cool_keeps_cursor",
            Self::CoolingFirst => "cooling_first",
            Self::FailedIssueNotCooled => "failed_issue_not_cooled",
            Self::SoleMemberIgnored => "sole_member_ignored",
        }
    }

    pub fn names() -> String {
        Self::ALL[1..]
            .iter()
            .map(|mutation| mutation.name())
            .collect::<Vec<_>>()
            .join("|")
    }

    const fn rule(self) -> Rule {
        match self {
            Self::None => Rule::None,
            Self::CoolKeepsCursor => Rule::CoolKeepsCursor,
            Self::CoolingFirst => Rule::CoolingFirst,
            Self::FailedIssueNotCooled => Rule::FailedIssueNotCooled,
            Self::SoleMemberIgnored => Rule::SoleMemberIgnored,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CredentialPoolStats {
    pub seeds: u64,
    pub slots: u64,
    pub issued: u64,
    pub held: u64,
    pub released: u64,
    pub rotated: u64,
    pub exhausted: u64,
    pub recovered: u64,
    pub stale: u64,
}

impl CredentialPoolStats {
    pub const fn add(&mut self, other: &Self) {
        self.seeds += other.seeds;
        self.slots += other.slots;
        self.issued += other.issued;
        self.held += other.held;
        self.released += other.released;
        self.rotated += other.rotated;
        self.exhausted += other.exhausted;
        self.recovered += other.recovered;
        self.stale += other.stale;
    }
}

struct Outcome {
    digest: u64,
    wrong: Option<String>,
    stats: CredentialPoolStats,
    shape: String,
}

struct Model {
    cooling: Vec<bool>,
    issued: Vec<Option<Vec<u8>>>,
}

struct Fake {
    member: usize,
    calls: AtomicU64,
    failing: AtomicBool,
    recoverable: AtomicBool,
}

impl Credential for Fake {
    type Issued = Vec<u8>;
    type Throttle = Option<Duration>;
    type Error = String;

    fn issue(&self) -> CredentialFuture<'_, Result<Vec<u8>, String>> {
        let call = self.calls.fetch_add(1, Ordering::Relaxed);
        let member = self.member;
        let issued = if self.failing.load(Ordering::Relaxed) {
            Err(format!("member {member} refused"))
        } else {
            Ok(format!("m{member}-{call}").into_bytes())
        };
        Box::pin(std::future::ready(issued))
    }

    fn fingerprint(issued: &Vec<u8>) -> Result<&[u8], String> {
        Ok(issued)
    }

    fn recover_unauthorized<'a>(
        &'a self,
        _: &'a Vec<u8>,
    ) -> CredentialFuture<'a, Result<bool, String>> {
        Box::pin(std::future::ready(Ok(self
            .recoverable
            .load(Ordering::Relaxed))))
    }

    fn recover_throttled<'a>(
        &'a self,
        _: &'a Vec<u8>,
        _: &'a Option<Duration>,
    ) -> CredentialFuture<'a, Result<bool, String>> {
        Box::pin(std::future::ready(Ok(false)))
    }

    fn wait(throttle: &Option<Duration>) -> Option<Duration> {
        *throttle
    }

    fn exhausted(failures: Vec<(usize, String)>) -> String {
        failures
            .into_iter()
            .map(|(_, error)| error)
            .collect::<Vec<_>>()
            .join("; ")
    }
}

fn settle<F: Future>(future: F) -> Result<F::Output, String> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Ok(output),
        Poll::Pending => Err("a pool future over ready credentials stayed pending".to_owned()),
    }
}

fn ready_besides(model: &Model, member: usize) -> bool {
    (0..model.cooling.len()).any(|other| other != member && !model.cooling[other])
}

fn check(rotation: &Rotation, model: &Model) -> Result<Vec<usize>, String> {
    let order = rotation.order();
    let mut seen = vec![false; model.cooling.len()];
    for &slot in &order {
        if slot >= seen.len() || std::mem::replace(&mut seen[slot], true) {
            return Err(format!("order {order:?} is not a permutation of the slots"));
        }
    }
    if seen.iter().any(|seen| !seen) {
        return Err(format!("order {order:?} leaves out a slot"));
    }
    if let Some(at) = order
        .windows(2)
        .position(|pair| model.cooling[pair[0]] && !model.cooling[pair[1]])
    {
        return Err(format!(
            "order {order:?} tries cooling slot {} before ready slot {}",
            order[at],
            order[at + 1]
        ));
    }
    let current = rotation.current();
    if !model.cooling[current] && order.first() != Some(&current) {
        return Err(format!(
            "the active slot {current} is ready but order {order:?} does not start with it"
        ));
    }
    for (slot, &cooling) in model.cooling.iter().enumerate() {
        if rotation.cooling_until(slot).is_some() != cooling {
            return Err(format!(
                "slot {slot} reports cooling={} but was {}",
                !cooling,
                if cooling { "held" } else { "released" }
            ));
        }
    }
    for (slot, credential) in model.issued.iter().enumerate() {
        if let Some(credential) = credential
            && rotation.slot_of(credential) != Some(slot)
        {
            return Err(format!(
                "the credential slot {slot} issued resolves to {:?}",
                rotation.slot_of(credential)
            ));
        }
    }
    Ok(order)
}

fn run(seed: u64, stats: &mut CredentialPoolStats, shape: &mut String) -> Result<u64, String> {
    let mut rng = Rng::derive(seed, "credential_pool");
    let slots = rng.range(SLOTS.0, SLOTS.1) as usize;
    let ops = rng.range(OPS.0, OPS.1);
    stats.slots += slots as u64;
    *shape = format!("slots={slots} ops={ops}");
    let rotation = Rotation::new(slots, HELD).map_err(|error| error.to_string())?;
    let mut model = Model {
        cooling: vec![false; slots],
        issued: vec![None; slots],
    };
    let mut digest = fnv(FNV_OFFSET, shape.as_bytes());
    check(&rotation, &model)?;
    for op in 0..ops {
        match rng.below(3) {
            0 => {
                let slot = rotation.order()[0];
                let credential = format!("credential-{seed}-{op}").into_bytes();
                rotation.issued(slot, &credential);
                model.issued[slot] = Some(credential);
                stats.issued += 1;
                if rotation.current() != slot {
                    return Err(format!(
                        "op {op}: slot {slot} issued but the active slot is {}",
                        rotation.current()
                    ));
                }
            }
            kind => {
                let slot = rng.pick(slots);
                let held = kind == 1;
                let rotated = rotation.cool(slot, Some(if held { HELD } else { Duration::ZERO }));
                if held {
                    model.cooling[slot] = true;
                    stats.held += 1;
                } else {
                    stats.released += 1;
                }
                let expected = (0..slots).any(|other| other != slot && !model.cooling[other]);
                if rotated != expected {
                    return Err(format!(
                        "op {op}: cooling slot {slot} reported rotated={rotated}, expected {expected}"
                    ));
                }
                if rotated {
                    stats.rotated += 1;
                    let current = rotation.current();
                    if held && (current == slot || model.cooling[current]) {
                        return Err(format!(
                            "op {op}: slot {slot} cooled with another ready, yet the active slot is {current}"
                        ));
                    }
                } else {
                    stats.exhausted += 1;
                }
            }
        }
        let order = check(&rotation, &model).map_err(|message| format!("op {op}: {message}"))?;
        for slot in order {
            digest = fnv(digest, &slot.to_le_bytes());
        }
    }
    run_pool(&mut rng, ops, stats, shape, &mut digest)?;
    Ok(digest)
}

fn run_pool(
    rng: &mut Rng,
    ops: u64,
    stats: &mut CredentialPoolStats,
    shape: &mut String,
    digest: &mut u64,
) -> Result<(), String> {
    let members = rng.range(MEMBERS.0, MEMBERS.1) as usize;
    shape.push_str(&format!(" members={members}"));
    let pool = Pool::new(
        (0..members)
            .map(|member| Fake {
                member,
                calls: AtomicU64::new(0),
                failing: AtomicBool::new(false),
                recoverable: AtomicBool::new(false),
            })
            .collect(),
        HELD,
    )
    .map_err(|error| error.to_string())?;
    let fakes = pool.members();
    let mut model = Model {
        cooling: vec![false; members],
        issued: vec![None; members],
    };
    check(pool.rotation(), &model)?;
    for op in 0..ops {
        match rng.below(5) {
            0 => {
                let fake = &fakes[rng.pick(members)];
                fake.failing.fetch_xor(true, Ordering::Relaxed);
            }
            1 => {
                let fake = &fakes[rng.pick(members)];
                fake.recoverable.fetch_xor(true, Ordering::Relaxed);
            }
            2 => {
                let order = pool.rotation().order();
                let before = fakes
                    .iter()
                    .map(|fake| fake.calls.load(Ordering::Relaxed))
                    .collect::<Vec<_>>();
                let failing = fakes
                    .iter()
                    .map(|fake| fake.failing.load(Ordering::Relaxed))
                    .collect::<Vec<_>>();
                let expected = order
                    .iter()
                    .position(|&member| !failing[member])
                    .map_or(order.as_slice(), |at| &order[..=at])
                    .to_vec();
                let issued = settle(pool.issue())?;
                let tried = (0..members)
                    .filter(|&member| fakes[member].calls.load(Ordering::Relaxed) != before[member])
                    .collect::<Vec<_>>();
                let mut wanted = expected.clone();
                wanted.sort_unstable();
                if tried != wanted {
                    return Err(format!(
                        "pool op {op}: issue tried {tried:?}, expected {wanted:?} from order {order:?}"
                    ));
                }
                for &member in &expected {
                    if failing[member] {
                        model.cooling[member] = true;
                    }
                }
                match issued {
                    Ok(token) => {
                        let winner = expected[expected.len() - 1];
                        if failing[winner] || !token.starts_with(format!("m{winner}-").as_bytes()) {
                            return Err(format!(
                                "pool op {op}: issue returned {} with member {winner} last tried",
                                String::from_utf8_lossy(&token)
                            ));
                        }
                        if pool.rotation().current() != winner {
                            return Err(format!(
                                "pool op {op}: member {winner} issued but the active slot is {}",
                                pool.rotation().current()
                            ));
                        }
                        model.issued[winner] = Some(token);
                        stats.issued += 1;
                    }
                    Err(_) if failing.iter().all(|&failing| failing) => stats.exhausted += 1,
                    Err(error) => {
                        return Err(format!(
                            "pool op {op}: issue failed with {error} though a member was healthy"
                        ));
                    }
                }
            }
            kind => {
                let pick = rng.pick(members);
                let (known, token) = match &model.issued[pick] {
                    Some(token) if rng.below(4) != 0 => (Some(pick), token.clone()),
                    _ => {
                        stats.stale += 1;
                        (None, STALE.to_vec())
                    }
                };
                let owner = known.or_else(|| (members == 1).then_some(0));
                let (recovered, expected) = if kind == 3 {
                    let recovered = settle(pool.recover_unauthorized(&token))??;
                    let expected = owner.is_some_and(|member| {
                        fakes[member].recoverable.load(Ordering::Relaxed) || {
                            model.cooling[member] = true;
                            ready_besides(&model, member)
                        }
                    });
                    (recovered, expected)
                } else {
                    let wait = match rng.below(3) {
                        0 => None,
                        1 => Some(HELD),
                        _ => Some(Duration::ZERO),
                    };
                    let recovered = settle(pool.recover_throttled(&token, &wait))??;
                    let expected = owner.is_some_and(|member| {
                        if wait == Some(Duration::ZERO) {
                            stats.released += 1;
                        } else {
                            stats.held += 1;
                            model.cooling[member] = true;
                        }
                        ready_besides(&model, member)
                    });
                    (recovered, expected)
                };
                if recovered != expected {
                    return Err(format!(
                        "pool op {op}: rejecting {} (owner {owner:?}) reported recovered={recovered}, expected {expected}",
                        String::from_utf8_lossy(&token)
                    ));
                }
                if recovered {
                    stats.recovered += 1;
                }
            }
        }
        let order =
            check(pool.rotation(), &model).map_err(|message| format!("pool op {op}: {message}"))?;
        for member in order {
            *digest = fnv(*digest, &member.to_le_bytes());
        }
    }
    Ok(())
}

fn run_seed(seed: u64, mutation: CredentialPoolMutation) -> Outcome {
    pool_sim::mutate(mutation.rule());
    crate::host::enter(seed, &Clock::new());
    let mut stats = CredentialPoolStats {
        seeds: 1,
        ..CredentialPoolStats::default()
    };
    let mut shape = String::new();
    let verdict = run(seed, &mut stats, &mut shape);
    pool_sim::mutate(Rule::None);
    let (digest, wrong) = match verdict {
        Ok(digest) => (digest, None),
        Err(message) => (0, Some(message)),
    };
    Outcome {
        digest,
        wrong,
        stats,
        shape,
    }
}

pub fn judge(
    seed: u64,
    mutation: CredentialPoolMutation,
    twice: bool,
    verbose: bool,
    totals: &mut CredentialPoolStats,
) -> Option<String> {
    let first = run_seed(seed, mutation);
    totals.add(&first.stats);
    if verbose {
        println!(
            "seed {seed} digest {:016x} {} stats={:?}",
            first.digest, first.shape, first.stats
        );
    }
    if first.wrong.is_some() || !twice {
        return first
            .wrong
            .map(|message| format!("{} :: {message}", first.shape));
    }
    let second = run_seed(seed, mutation);
    (second.digest != first.digest || second.wrong.is_some()).then(|| {
        format!(
            "{} :: nondeterminism: digest {:016x} then {:016x}",
            first.shape, first.digest, second.digest
        )
    })
}

pub fn replay(seed: u64, mutation: CredentialPoolMutation) -> String {
    let mut command = format!("nanocode-sim --scenario credential_pool --seed {seed}");
    if mutation != CredentialPoolMutation::None {
        command.push_str(" --mutation ");
        command.push_str(mutation.name());
    }
    command
}

pub fn report(
    seeds: &Range<u64>,
    passed: u64,
    failed: u64,
    twice: bool,
    mutation: CredentialPoolMutation,
    totals: &CredentialPoolStats,
) -> ExitCode {
    println!(
        "RESULT seeds={}..{} scenario=credential_pool mutation={} passed={passed} failed={failed} twice={twice} stats={totals:?}",
        seeds.start,
        seeds.end,
        mutation.name()
    );
    match mutation {
        CredentialPoolMutation::None if failed == 0 => ExitCode::SUCCESS,
        CredentialPoolMutation::None => ExitCode::FAILURE,
        _ if failed > 0 => {
            println!("MUTATION {} caught by {failed} seeds", mutation.name());
            ExitCode::SUCCESS
        }
        _ => {
            println!("MUTATION {} NOT caught", mutation.name());
            ExitCode::FAILURE
        }
    }
}
