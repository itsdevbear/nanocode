use std::{sync::Arc, time::Duration};

use nanocode_credential_pool::Rotation;
use nanocode_http::types::header::{AUTHORIZATION, HeaderMap};
use nanocode_platform::UNIX_EPOCH;

use crate::{ClaudeAuthFuture, ClaudeAuthProvider, ClaudeAuthUnavailable};

const UNIFIED_RESET: &str = "anthropic-ratelimit-unified-reset";

pub struct ClaudeAuthPool {
    members: Box<[Arc<dyn ClaudeAuthProvider>]>,
    rotation: Rotation,
}

impl ClaudeAuthPool {
    pub fn new(
        members: Vec<Arc<dyn ClaudeAuthProvider>>,
        cooldown: Duration,
    ) -> Result<Self, ClaudeAuthUnavailable> {
        let rotation = Rotation::new(members.len(), cooldown)
            .map_err(|error| ClaudeAuthUnavailable::new(error.to_string()))?;
        Ok(Self {
            members: members.into_boxed_slice(),
            rotation,
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    #[must_use]
    pub fn current(&self) -> usize {
        self.rotation.current()
    }

    #[must_use]
    pub fn cooling_until(&self, member: usize) -> Option<nanocode_platform::SystemTime> {
        self.rotation.cooling_until(member)
    }

    #[must_use]
    pub fn member_of(&self, issued: &HeaderMap) -> Option<usize> {
        credential(issued).and_then(|credential| self.rotation.slot_of(credential))
    }
}

impl ClaudeAuthProvider for ClaudeAuthPool {
    fn headers(&self) -> ClaudeAuthFuture<'_, Result<HeaderMap, ClaudeAuthUnavailable>> {
        Box::pin(async move {
            let mut reasons = Vec::new();
            for member in self.rotation.order() {
                match self.members[member].headers().await {
                    Ok(headers) => {
                        let Some(credential) = credential(&headers) else {
                            reasons.push(format!(
                                "credential {member} issued no authorization header"
                            ));
                            self.rotation.cool(member, None);
                            continue;
                        };
                        self.rotation.issued(member, credential);
                        return Ok(headers);
                    }
                    Err(error) => {
                        reasons.push(format!("credential {member}: {}", error.reason()));
                        self.rotation.cool(member, None);
                    }
                }
            }
            Err(ClaudeAuthUnavailable::new(reasons.join("; ")))
        })
    }

    fn recover_unauthorized<'a>(
        &'a self,
        rejected: &'a HeaderMap,
    ) -> ClaudeAuthFuture<'a, Result<bool, ClaudeAuthUnavailable>> {
        Box::pin(async move {
            let Some(member) = self.member_of(rejected) else {
                return Ok(false);
            };
            match self.members[member].recover_unauthorized(rejected).await {
                Ok(true) => Ok(true),
                Ok(false) => Ok(self.rotation.cool(member, None)),
                Err(error) => {
                    if self.rotation.cool(member, None) {
                        Ok(true)
                    } else {
                        Err(error)
                    }
                }
            }
        })
    }

    fn recover_throttled<'a>(
        &'a self,
        rejected: &'a HeaderMap,
        response: &'a HeaderMap,
    ) -> ClaudeAuthFuture<'a, Result<bool, ClaudeAuthUnavailable>> {
        Box::pin(async move {
            let Some(member) = self.member_of(rejected) else {
                return Ok(false);
            };
            if self.members[member]
                .recover_throttled(rejected, response)
                .await?
            {
                return Ok(true);
            }
            Ok(self.rotation.cool(member, throttled_for(response)))
        })
    }
}

fn credential(headers: &HeaderMap) -> Option<&[u8]> {
    headers
        .get(AUTHORIZATION)
        .or_else(|| headers.get("x-api-key"))
        .map(nanocode_http::types::header::HeaderValue::as_bytes)
        .filter(|value| !value.is_empty())
}

fn throttled_for(response: &HeaderMap) -> Option<Duration> {
    let reset = response
        .get(UNIFIED_RESET)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .and_then(|seconds| {
            (UNIX_EPOCH + Duration::from_secs(seconds))
                .duration_since(nanocode_platform::system_time())
                .ok()
        });
    crate::retry_after(response).max(reset)
}
