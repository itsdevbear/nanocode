use std::{sync::Arc, time::Duration};

use nanocode_credential_pool::Rotation;

use super::{OpenAiAuth, OpenAiAuthError, OpenAiAuthFuture, OpenAiAuthSnapshot, OpenAiAuthSource};

pub(super) struct OpenAiAuthPool {
    members: Box<[OpenAiAuth]>,
    rotation: Rotation,
}

impl OpenAiAuthPool {
    pub(super) fn new(
        members: Vec<OpenAiAuth>,
        cooldown: Duration,
    ) -> Result<Self, OpenAiAuthError> {
        let rotation = Rotation::new(members.len(), cooldown)
            .map_err(|error| OpenAiAuthError::Unavailable(Arc::from(error.to_string())))?;
        Ok(Self {
            members: members.into_boxed_slice(),
            rotation,
        })
    }

    fn issuer(&self, rejected: &OpenAiAuthSnapshot) -> Option<usize> {
        rejected
            .sends_bearer()
            .then(|| self.rotation.slot_of(rejected.bearer().as_bytes()))
            .flatten()
    }
}

impl OpenAiAuthSource for OpenAiAuthPool {
    fn validate(&self) -> Result<(), OpenAiAuthError> {
        let mut first = None;
        for member in &self.members {
            match member.validate() {
                Ok(()) => return Ok(()),
                Err(error) => {
                    first.get_or_insert(error);
                }
            }
        }
        first.map_or(Ok(()), Err)
    }

    fn snapshot(&self) -> OpenAiAuthFuture<'_, Result<OpenAiAuthSnapshot, OpenAiAuthError>> {
        Box::pin(async move {
            let mut reasons = Vec::new();
            for member in self.rotation.order() {
                match self.members[member].snapshot().await {
                    Ok(snapshot) if snapshot.sends_bearer() => {
                        self.rotation.issued(member, snapshot.bearer().as_bytes());
                        return Ok(snapshot);
                    }
                    Ok(_) => {
                        reasons.push(format!("credential {member} issued no bearer"));
                        self.rotation.cool(member, None);
                    }
                    Err(error) => {
                        reasons.push(format!("credential {member}: {error}"));
                        self.rotation.cool(member, None);
                    }
                }
            }
            Err(OpenAiAuthError::Unavailable(Arc::from(reasons.join("; "))))
        })
    }

    fn recover_unauthorized(
        &self,
        rejected: &OpenAiAuthSnapshot,
    ) -> OpenAiAuthFuture<'_, Result<(), OpenAiAuthError>> {
        let rejected = rejected.clone();
        Box::pin(async move {
            let Some(member) = self.issuer(&rejected) else {
                return Err(OpenAiAuthError::LoginRequired(Arc::from(
                    "the rejected credential is not in this pool",
                )));
            };
            match self.members[member].recover_unauthorized(&rejected).await {
                Ok(()) => Ok(()),
                Err(_) if self.rotation.cool(member, None) => Ok(()),
                Err(error) => Err(error),
            }
        })
    }

    fn recover_throttled(
        &self,
        rejected: &OpenAiAuthSnapshot,
        retry_after: Option<Duration>,
    ) -> OpenAiAuthFuture<'_, Result<bool, OpenAiAuthError>> {
        let rejected = rejected.clone();
        Box::pin(async move {
            let Some(member) = self.issuer(&rejected) else {
                return Ok(false);
            };
            if self.members[member]
                .recover_throttled(&rejected, retry_after)
                .await?
            {
                return Ok(true);
            }
            Ok(self.rotation.cool(member, retry_after))
        })
    }
}
