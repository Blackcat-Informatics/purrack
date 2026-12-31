// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! What an event of the network changes about an account.

use purrack_atproto::Object;
use purrack_exchange::{Clock, Fetch, TxtLookup};
use purrack_identity::{Account, AccountStatus, Confirmation};

use crate::error::ResolveError;
use crate::resolver::Resolver;

/// What an event did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventOutcome {
    /// Nothing: the event has another type, is about another account or breaks its schema.
    Ignored,
    /// The account has the status that its host states.
    Status,
    /// The document was read again, and this is the state of the handle that it claims. After
    /// an error the account is stale, and also if the clock went back. No host may then write
    /// for it until [`Resolver::refresh`] takes a document.
    Identity(Result<Confirmation, ResolveError>),
}

impl<F: Fetch, T: TxtLookup, C: Clock> Resolver<F, T, C> {
    /// Apply one event of `com.atproto.sync.subscribeRepos` to `account`. `kind` is the type
    /// in the header of the event, and `event` its body. `now` is the time in milliseconds
    /// since the Unix epoch, from the clock that the account uses.
    ///
    /// An `#identity` event says that something changed and not what. So its content decides
    /// nothing: the document and the handle are looked up. An `#account` event has no
    /// signature, so pass on only those that come from the host of the account.
    pub fn apply_event(
        &self,
        account: &mut Account,
        kind: &str,
        event: &Object,
        now: i64,
    ) -> EventOutcome {
        let did = account.identity().did();
        match kind {
            "#account" => match AccountStatus::read(did, event) {
                Some(status) => {
                    account.status = status;
                    EventOutcome::Status
                }
                None => EventOutcome::Ignored,
            },
            "#identity" if event.text("did") == Some(did.as_str()) => {
                let found = self
                    .budget()
                    .and_then(|budget| Ok((self.identity_within(did, budget)?, budget)));
                EventOutcome::Identity(match found {
                    Ok((identity, budget)) => {
                        let confirmation = self.confirm_within(&identity, Some(budget));
                        if !account.refresh(identity, now) {
                            // The clock went back, so the last document must not stand.
                            account.refute(now);
                        }
                        Ok(confirmation)
                    }
                    Err(error) => {
                        account.refute(now);
                        Err(error)
                    }
                })
            }
            _ => EventOutcome::Ignored,
        }
    }
}
