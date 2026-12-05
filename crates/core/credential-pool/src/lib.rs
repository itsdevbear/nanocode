use std::{
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use nanocode_platform::{SystemTime, UNIX_EPOCH};

pub mod sim;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmptyRotation;

impl std::fmt::Display for EmptyRotation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a credential pool needs at least one credential")
    }
}

impl std::error::Error for EmptyRotation {}

pub struct Rotation {
    cursor: AtomicUsize,
    cooldown: Duration,
    slots: Box<[Slot]>,
}

#[derive(Default)]
struct Slot {
    cooling_until: AtomicU64,
    issued: AtomicU64,
}

impl Rotation {
    pub fn new(len: usize, cooldown: Duration) -> Result<Self, EmptyRotation> {
        if len == 0 {
            return Err(EmptyRotation);
        }
        Ok(Self {
            cursor: AtomicUsize::new(0),
            cooldown,
            slots: (0..len).map(|_| Slot::default()).collect(),
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    #[must_use]
    pub fn current(&self) -> usize {
        self.cursor.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn order(&self) -> Vec<usize> {
        let now = now_millis();
        let start = self.current();
        let len = self.slots.len();
        let mut ready = Vec::with_capacity(len);
        let mut cooling = Vec::new();
        for slot in (0..len).map(|offset| (start + offset) % len) {
            let until = self.slots[slot].cooling_until.load(Ordering::Acquire);
            if until <= now {
                ready.push(slot);
            } else {
                cooling.push((until, slot));
            }
        }
        cooling.sort_unstable();
        let cooling = cooling.into_iter().map(|(_, slot)| slot);
        if sim::mutated(sim::Mutation::CoolingFirst) {
            return cooling.chain(ready).collect();
        }
        ready.extend(cooling);
        ready
    }

    #[must_use]
    pub fn cooling_until(&self, slot: usize) -> Option<SystemTime> {
        let until = self.slots.get(slot)?.cooling_until.load(Ordering::Acquire);
        (until > now_millis()).then(|| UNIX_EPOCH + Duration::from_millis(until))
    }

    pub fn issued(&self, slot: usize, credential: &[u8]) {
        let Some(entry) = self.slots.get(slot) else {
            return;
        };
        entry
            .issued
            .store(fingerprint(credential), Ordering::Release);
        self.cursor.store(slot, Ordering::Release);
    }

    #[must_use]
    pub fn slot_of(&self, credential: &[u8]) -> Option<usize> {
        let fingerprint = fingerprint(credential);
        self.slots
            .iter()
            .position(|slot| slot.issued.load(Ordering::Acquire) == fingerprint)
    }

    pub fn cool(&self, slot: usize, retry_after: Option<Duration>) -> bool {
        let Some(entry) = self.slots.get(slot) else {
            return false;
        };
        let wait =
            u64::try_from(retry_after.unwrap_or(self.cooldown).as_millis()).unwrap_or(u64::MAX);
        let now = now_millis();
        entry
            .cooling_until
            .fetch_max(now.saturating_add(wait), Ordering::AcqRel);
        let next = self.order().into_iter().find(|&other| {
            other != slot && self.slots[other].cooling_until.load(Ordering::Acquire) <= now
        });
        match next {
            Some(_) if sim::mutated(sim::Mutation::CoolKeepsCursor) => true,
            Some(next) => {
                let _ =
                    self.cursor
                        .compare_exchange(slot, next, Ordering::AcqRel, Ordering::Acquire);
                true
            }
            None => false,
        }
    }
}

fn fingerprint(credential: &[u8]) -> u64 {
    nanocode_digest::xxh64(credential, 0).max(1)
}

fn now_millis() -> u64 {
    nanocode_platform::system_time()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
