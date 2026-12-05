use std::{
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use nanocode_platform::{SystemTime, UNIX_EPOCH};

pub mod sim;

pub const UNHINTED_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmptyRotation;

impl std::fmt::Display for EmptyRotation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a credential pool needs at least one credential")
    }
}

impl std::error::Error for EmptyRotation {}

#[must_use]
pub fn is_account_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[cfg(not(target_family = "wasm"))]
pub type CredentialFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[cfg(target_family = "wasm")]
pub type CredentialFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

pub trait Credential: Send + Sync {
    type Issued: Sync;
    type Throttle: Sync;
    type Error: Send + std::fmt::Display;

    fn issue(&self) -> CredentialFuture<'_, Result<Self::Issued, Self::Error>>;

    fn fingerprint(issued: &Self::Issued) -> Result<&[u8], Self::Error>;

    fn recover_unauthorized<'a>(
        &'a self,
        rejected: &'a Self::Issued,
    ) -> CredentialFuture<'a, Result<bool, Self::Error>>;

    fn recover_throttled<'a>(
        &'a self,
        rejected: &'a Self::Issued,
        throttle: &'a Self::Throttle,
    ) -> CredentialFuture<'a, Result<bool, Self::Error>>;

    fn wait(throttle: &Self::Throttle) -> Option<Duration>;

    fn exhausted(failures: Vec<(usize, Self::Error)>) -> Self::Error;
}

pub struct Pool<C> {
    members: Box<[C]>,
    rotation: Rotation,
}

impl<C: Credential> Pool<C> {
    pub fn new(members: Vec<C>, cooldown: Duration) -> Result<Self, EmptyRotation> {
        Ok(Self {
            rotation: Rotation::new(members.len(), cooldown)?,
            members: members.into_boxed_slice(),
        })
    }

    #[must_use]
    pub fn members(&self) -> &[C] {
        &self.members
    }

    #[must_use]
    pub const fn rotation(&self) -> &Rotation {
        &self.rotation
    }

    #[must_use]
    pub fn member_of(&self, issued: &C::Issued) -> Option<usize> {
        C::fingerprint(issued)
            .ok()
            .and_then(|credential| self.rotation.slot_of(credential))
    }

    fn owner(&self, rejected: &C::Issued) -> Option<usize> {
        self.member_of(rejected).or_else(|| {
            (self.members.len() == 1 && !sim::mutated(sim::Mutation::SoleMemberIgnored))
                .then_some(0)
        })
    }

    pub async fn issue(&self) -> Result<C::Issued, C::Error> {
        let mut failures = Vec::new();
        for member in self.rotation.order() {
            let issued = self.members[member].issue().await.and_then(|issued| {
                self.rotation.issued(member, C::fingerprint(&issued)?);
                Ok(issued)
            });
            let Err(error) = issued else {
                return issued;
            };
            nanocode_trace::warn!(target: "nanocode_credential_pool", member, error = %error, "a pooled credential failed to issue");
            if !sim::mutated(sim::Mutation::FailedIssueNotCooled) {
                self.rotation.cool(member, None);
            }
            failures.push((member, error));
        }
        Err(C::exhausted(failures))
    }

    pub async fn recover_unauthorized(&self, rejected: &C::Issued) -> Result<bool, C::Error> {
        let Some(member) = self.owner(rejected) else {
            return Ok(false);
        };
        match self.members[member].recover_unauthorized(rejected).await {
            Ok(true) => Ok(true),
            Ok(false) => Ok(self.rotation.cool(member, None)),
            Err(error) if self.rotation.cool(member, None) => {
                nanocode_trace::warn!(target: "nanocode_credential_pool", member, error = %error, "a pooled credential failed to recover; rotating");
                Ok(true)
            }
            Err(error) => Err(error),
        }
    }

    pub async fn recover_throttled(
        &self,
        rejected: &C::Issued,
        throttle: &C::Throttle,
    ) -> Result<bool, C::Error> {
        let Some(member) = self.owner(rejected) else {
            return Ok(false);
        };
        Ok(self.members[member]
            .recover_throttled(rejected, throttle)
            .await?
            || self.rotation.cool(member, C::wait(throttle)))
    }
}

pub struct Rotation {
    cursor: AtomicUsize,
    cooldown: Duration,
    slots: Box<[Slot]>,
}

#[derive(Default)]
struct Slot {
    cooling_until_ms: AtomicU64,
    issued_fingerprint: AtomicU64,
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
    pub fn current(&self) -> usize {
        self.cursor.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn order(&self) -> Vec<usize> {
        let now_ms = nanocode_platform::unix_millis();
        let start = self.current();
        let len = self.slots.len();
        let cooling_first = sim::mutated(sim::Mutation::CoolingFirst);
        let mut order = (0..len)
            .map(|offset| {
                let slot = (start + offset) % len;
                let until_ms = self.slots[slot].cooling_until_ms.load(Ordering::Acquire);
                ((until_ms > now_ms).then_some(until_ms), slot)
            })
            .collect::<Vec<_>>();
        order.sort_by_key(|&(cooling, _)| (cooling.is_some() != cooling_first, cooling));
        order.into_iter().map(|(_, slot)| slot).collect()
    }

    #[must_use]
    pub fn cooling_until(&self, slot: usize) -> Option<SystemTime> {
        assert!(slot < self.slots.len(), "a queried slot is in the rotation");
        let until_ms = self.slots[slot].cooling_until_ms.load(Ordering::Acquire);
        (until_ms > nanocode_platform::unix_millis())
            .then(|| UNIX_EPOCH + Duration::from_millis(until_ms))
    }

    pub fn issued(&self, slot: usize, credential: &[u8]) {
        assert!(
            slot < self.slots.len(),
            "an issuing slot is in the rotation"
        );
        self.slots[slot]
            .issued_fingerprint
            .store(fingerprint(credential), Ordering::Release);
        self.cursor.store(slot, Ordering::Release);
    }

    #[must_use]
    pub fn slot_of(&self, credential: &[u8]) -> Option<usize> {
        let fingerprint = fingerprint(credential);
        self.slots
            .iter()
            .position(|slot| slot.issued_fingerprint.load(Ordering::Acquire) == fingerprint)
    }

    pub fn cool(&self, slot: usize, retry_after: Option<Duration>) -> bool {
        let len = self.slots.len();
        assert!(slot < len, "a cooling slot is in the rotation");
        let wait_ms =
            u64::try_from(retry_after.unwrap_or(self.cooldown).as_millis()).unwrap_or(u64::MAX);
        let now_ms = nanocode_platform::unix_millis();
        self.slots[slot]
            .cooling_until_ms
            .fetch_max(now_ms.saturating_add(wait_ms), Ordering::AcqRel);
        let next = (1..len)
            .map(|offset| (slot + offset) % len)
            .find(|&other| self.slots[other].cooling_until_ms.load(Ordering::Acquire) <= now_ms);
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
