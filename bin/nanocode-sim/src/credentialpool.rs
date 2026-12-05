use std::{ops::Range, process::ExitCode, time::Duration};

use nanocode_credential_pool::{
    Rotation,
    sim::{self as pool_sim, Mutation as Rule},
};

use crate::{
    executor::Clock,
    rng::{FNV_OFFSET, Rng, fnv},
};

const SLOTS: (u64, u64) = (1, 8);
const OPS: (u64, u64) = (1, 96);
const HELD: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialPoolMutation {
    None,
    CoolKeepsCursor,
    CoolingFirst,
}

impl CredentialPoolMutation {
    const ALL: [Self; 3] = [Self::None, Self::CoolKeepsCursor, Self::CoolingFirst];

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
    Ok(digest)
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
