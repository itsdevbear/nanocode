use std::{sync::Arc, time::Duration};

use nanocode_credential_pool::{Credential, CredentialFuture, Pool};

use super::{OpenAiAuth, OpenAiAuthError, OpenAiAuthFuture, OpenAiAuthSnapshot, OpenAiAuthSource};

struct Member(OpenAiAuth);

impl Credential for Member {
    type Issued = OpenAiAuthSnapshot;
    type Throttle = Option<Duration>;
    type Error = OpenAiAuthError;

    fn issue(&self) -> CredentialFuture<'_, Result<OpenAiAuthSnapshot, OpenAiAuthError>> {
        self.0.source.snapshot()
    }

    fn fingerprint(issued: &OpenAiAuthSnapshot) -> Result<&[u8], OpenAiAuthError> {
        if issued.sends_bearer() {
            Ok(issued.bearer().as_bytes())
        } else {
            Err(OpenAiAuthError::Unavailable(Arc::from("issued no bearer")))
        }
    }

    fn recover_unauthorized<'a>(
        &'a self,
        rejected: &'a OpenAiAuthSnapshot,
    ) -> CredentialFuture<'a, Result<bool, OpenAiAuthError>> {
        Box::pin(async move { self.0.recover_unauthorized(rejected).await.map(|()| true) })
    }

    fn recover_throttled<'a>(
        &'a self,
        rejected: &'a OpenAiAuthSnapshot,
        retry_after: &'a Option<Duration>,
    ) -> CredentialFuture<'a, Result<bool, OpenAiAuthError>> {
        self.0.source.recover_throttled(rejected, *retry_after)
    }

    fn wait(retry_after: &Option<Duration>) -> Option<Duration> {
        *retry_after
    }

    fn exhausted(failures: Vec<(usize, OpenAiAuthError)>) -> OpenAiAuthError {
        OpenAiAuthError::Unavailable(Arc::from(
            failures
                .iter()
                .map(|(member, error)| format!("credential {member}: {error}"))
                .collect::<Vec<_>>()
                .join("; "),
        ))
    }
}

pub(super) struct OpenAiAuthPool(Pool<Member>);

impl OpenAiAuthPool {
    pub(super) fn new(
        members: Vec<OpenAiAuth>,
        cooldown: Duration,
    ) -> Result<Self, OpenAiAuthError> {
        Pool::new(members.into_iter().map(Member).collect(), cooldown)
            .map(Self)
            .map_err(|error| OpenAiAuthError::Unavailable(Arc::from(error.to_string())))
    }
}

impl OpenAiAuthSource for OpenAiAuthPool {
    fn validate(&self) -> Result<(), OpenAiAuthError> {
        let mut first = None;
        for member in self.0.members() {
            match member.0.validate() {
                Ok(()) => return Ok(()),
                Err(error) => {
                    first.get_or_insert(error);
                }
            }
        }
        first.map_or(Ok(()), Err)
    }

    fn snapshot(&self) -> OpenAiAuthFuture<'_, Result<OpenAiAuthSnapshot, OpenAiAuthError>> {
        Box::pin(self.0.issue())
    }

    fn recover_unauthorized(
        &self,
        rejected: &OpenAiAuthSnapshot,
    ) -> OpenAiAuthFuture<'_, Result<(), OpenAiAuthError>> {
        let rejected = rejected.clone();
        Box::pin(async move {
            if self.0.recover_unauthorized(&rejected).await? {
                Ok(())
            } else {
                Err(OpenAiAuthError::LoginRequired(Arc::from(
                    "no pooled credential can replace the rejected one",
                )))
            }
        })
    }

    fn recover_throttled(
        &self,
        rejected: &OpenAiAuthSnapshot,
        retry_after: Option<Duration>,
    ) -> OpenAiAuthFuture<'_, Result<bool, OpenAiAuthError>> {
        let rejected = rejected.clone();
        Box::pin(async move { self.0.recover_throttled(&rejected, &retry_after).await })
    }
}
