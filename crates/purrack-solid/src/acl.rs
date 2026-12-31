// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrack_acl::acp::AcrDocument;
use purrack_acl::wac::{AclDocument, Target};
use purrack_exchange::header::HeaderError;
use purrack_exchange::{Clock, Fetch};
use purrack_write::{Format, RequestError, create, replace};

use crate::client::{Client, without_query};
use crate::error::ReadError;
use crate::resource::Resource;
use crate::write::Written;

/// The access control document of a resource, in the language its server states.
#[derive(Clone, Debug)]
pub struct AccessControl {
    url: String,
    document: AccessDocument,
}

/// The document, parsed by the access control language that its server uses.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum AccessDocument {
    /// Web Access Control, which states no type for the document.
    Wac(AclDocument),
    /// Access Control Policy, which states the type `acp:AccessControlResource`.
    Acp(AcrDocument),
}

impl AccessControl {
    /// The URL that answered with the document. Its relative references resolve
    /// against this URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The document.
    #[must_use]
    pub const fn document(&self) -> &AccessDocument {
        &self.document
    }

    pub(crate) const fn new(url: String, document: AccessDocument) -> Self {
        Self { url, document }
    }
}

/// The place of the access control document of a resource, with the version of the document
/// that was read. [`Client::access_target`] gives it, and [`Client::write_access`] writes there.
///
/// [`Debug`](fmt::Debug) leaves out the document and its version, which can be private.
#[derive(Clone)]
pub struct AccessTarget {
    resource: String,
    url: String,
    root: Result<bool, HeaderError>,
    version: Option<String>,
    control: Option<AccessControl>,
}

impl fmt::Debug for AccessTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTarget")
            .field("resource", &self.resource)
            .field("url", &self.url)
            .field("root", &self.root)
            .field("has_document", &self.control.is_some())
            .finish_non_exhaustive()
    }
}

impl AccessTarget {
    /// `resource` answered for the resource, and `response` for its document.
    pub(crate) fn new(
        resource: &Resource,
        response: &Resource,
        control: Option<AccessControl>,
    ) -> Self {
        // A path of "/" has no container above it, so nothing can be inherited there.
        let root = resource.is_storage() || resource.iri().path() == "/";
        // A malformed line can hide the statement that the resource is a storage.
        let fault = resource.link_faults().first().filter(|_| !root);
        Self {
            resource: without_query(resource.iri()),
            url: response.url().to_owned(),
            root: fault.map_or(Ok(root), |fault| Err(*fault)),
            version: response.header("etag").map(str::to_owned),
            control,
        }
    }

    /// The URL of the resource that the document controls, without a query.
    #[must_use]
    pub fn resource(&self) -> &str {
        &self.resource
    }

    /// The URL of the document. The names of new records are usually fragments of it.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The document as it was read, or `None` if there is none yet.
    #[must_use]
    pub const fn control(&self) -> Option<&AccessControl> {
        self.control.as_ref()
    }

    pub(crate) fn into_control(self) -> Option<AccessControl> {
        self.control
    }

    /// The Turtle of `document`, after the checks that need no request.
    fn turtle(&self, document: &AccessDocument) -> Result<Vec<u8>, AccessWriteError> {
        let current = self.control.as_ref().map(AccessControl::document);
        let written = match (document, current) {
            (AccessDocument::Wac(_), Some(AccessDocument::Acp(_)))
            | (AccessDocument::Acp(_), Some(AccessDocument::Wac(_))) => {
                return Err(AccessWriteError::Language {
                    url: self.url.clone(),
                });
            }
            (AccessDocument::Wac(document), _) => {
                let root = self.root.map_err(|error| AccessWriteError::Root {
                    url: self.resource.clone(),
                    error,
                })?;
                document.to_turtle(if root {
                    Target::Root(&self.resource)
                } else {
                    Target::Other
                })
            }
            (AccessDocument::Acp(document), _) => document.to_turtle(),
        };
        written.map_err(|error| AccessWriteError::Document {
            url: self.url.clone(),
            error: Box::new(error),
        })
    }
}

/// Why [`Client::write_access`] gives no outcome. Only with [`AccessWriteError::Send`] can the
/// server have made the write.
#[derive(Debug)]
#[non_exhaustive]
pub enum AccessWriteError {
    /// The document is refused, such as a WAC document for the root of a storage that gives
    /// nobody `acl:Control`. The text of the error leaves out the cause, which can quote the
    /// document, and [`source`](core::error::Error::source) gives it.
    Document {
        /// The URL of the document.
        url: String,
        /// The reason.
        error: Box<purrack_acl::Error>,
    },
    /// The server has a document in the other access control language.
    Language {
        /// The URL of the document.
        url: String,
    },
    /// A malformed line of the field `Link` can hide that the resource is the root of a
    /// storage, so the check of a WAC document for a root cannot be left out.
    Root {
        /// The URL of the resource.
        url: String,
        /// The first fault in the field.
        error: HeaderError,
    },
    /// The server gave its document no `ETag`, so a replacement could undo the change of
    /// another client.
    NoVersion {
        /// The URL of the document.
        url: String,
    },
    /// The condition of the request cannot be written, such as one with a weak `ETag`.
    Request(RequestError),
    /// The write gave no outcome, as for [`Client::write`]. It can be in doubt.
    Send(ReadError),
}

impl fmt::Display for AccessWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Document { url, .. } => {
                write!(f, "the access control document for <{url}> is refused")
            }
            Self::Language { url } => {
                write!(f, "<{url}> is in the other access control language")
            }
            Self::Root { url, error } => write!(
                f,
                "<{url}> can be the root of a storage, and its field Link is malformed: {error}"
            ),
            Self::NoVersion { url } => write!(f, "<{url}> has no entity tag"),
            Self::Request(error) => write!(f, "the write is refused: {error}"),
            Self::Send(error) => write!(f, "the write has no outcome: {error}"),
        }
    }
}

impl core::error::Error for AccessWriteError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Document { error, .. } => Some(error.as_ref()),
            Self::Request(error) => Some(error),
            Self::Send(error) => Some(error),
            Self::Language { .. } | Self::Root { .. } | Self::NoVersion { .. } => None,
        }
    }
}

impl<F: Fetch, C: Clock> Client<F, C> {
    /// Write the whole access control document at `target`, as Turtle, with one request.
    ///
    /// The write replaces the version that `target` was read with, or creates the document if
    /// there was none. If the document changed or appeared since, a server that evaluates the
    /// condition writes nothing, and the outcome is
    /// [`PreconditionFailed`](purrack_write::Outcome::PreconditionFailed). Read the target again
    /// then. A server that refuses the agent answers so first, for example with a 403.
    ///
    /// A resource with a WAC document of its own inherits nothing. So a first document must
    /// hold every rule that the resource needs, and also the `acl:Control` of its owner.
    /// [`Client::wac_effective`] gives the rules that applied before.
    ///
    /// A WAC document for the root of a storage must give an agent `acl:Control`. The resource
    /// is a root if its server says so with a `Link` to `pim:Storage`, or if its path is `/`.
    /// The check does not see that another resource names the document of a root as its own.
    /// If there is no document yet, the caller must know the language of the server. An ACP
    /// document has no such check, so a wrong choice for a root leaves it out.
    ///
    /// # Errors
    /// [`AccessWriteError`]. For each reason but [`AccessWriteError::Send`], nothing was sent.
    pub fn write_access(
        &self,
        target: &AccessTarget,
        document: &AccessDocument,
    ) -> Result<Written, AccessWriteError> {
        let body = target.turtle(document)?;
        let media_type = Format::Turtle.media_type();
        let request = match (&target.control, &target.version) {
            (None, _) => create(&target.url, media_type, body),
            (Some(_), Some(version)) => replace(&target.url, version, media_type, body),
            (Some(_), None) => {
                return Err(AccessWriteError::NoVersion {
                    url: target.url.clone(),
                });
            }
        };
        let request = request.map_err(AccessWriteError::Request)?;
        self.write(&request).map_err(AccessWriteError::Send)
    }
}
