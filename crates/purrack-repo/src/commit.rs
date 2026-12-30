// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The signed top of a repository.

use core::fmt;

use purrack_atproto::{Cid, Codec, Data, DataError, Did, Limits, Object, Tid};
use purrack_identity::{Identity, Purpose, SecretKey, SignError, VerifySignature};

/// The version of the repository format.
const VERSION: i64 = 3;

/// A commit before its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    /// The account.
    pub did: Did,
    /// The top node of the tree.
    pub data: Cid,
    /// The revision, which increases with each commit.
    pub rev: Tid,
    /// The commit before. It is null in nearly every repository.
    pub prev: Option<Cid>,
}

/// A signed commit.
///
/// The revision, the top node and the identifier of the commit are three
/// different things: a commit after a change of the signing key has the same top
/// node, and each commit has its own revision and identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    content: Draft,
    signature: [u8; 64],
    bytes: Vec<u8>,
    cid: Cid,
}

/// Why bytes are no commit, or why a commit does not hold.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommitError {
    /// The bytes are not one object of the data model.
    Data(DataError),
    /// This field is missing, wrong or unknown.
    Field(String),
    /// The commit belongs to another account.
    OtherAccount,
    /// The account names no signing key.
    NoSigningKey,
    /// The signature is not one of the present signing key.
    Signature,
    /// The host did not sign.
    Sign(SignError),
}

impl fmt::Display for CommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Data(_) => f.write_str("the commit is not valid data"),
            Self::Field(name) => write!(f, "the field {name:?} of the commit is not valid"),
            Self::OtherAccount => f.write_str("the commit belongs to another account"),
            Self::NoSigningKey => f.write_str("the account names no signing key"),
            Self::Signature => {
                f.write_str("the signing key of the account did not sign the commit")
            }
            Self::Sign(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for CommitError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Data(error) => Some(error),
            Self::Sign(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DataError> for CommitError {
    fn from(error: DataError) -> Self {
        Self::Data(error)
    }
}

impl Draft {
    /// The bytes to sign with ECDSA and SHA-256, by the signing key of the
    /// account.
    ///
    /// # Errors
    /// [`DataError`] if the fields give no object.
    pub fn message(&self) -> Result<Vec<u8>, DataError> {
        Ok(Object::new(self.fields())?.to_drisl())
    }

    /// The commit with its `signature`: the 32 bytes of `r`, then the 32 bytes
    /// of the lower `s`. [`Commit::verify`] checks it.
    ///
    /// # Errors
    /// As for [`message`](Self::message).
    pub fn sign(self, signature: [u8; 64]) -> Result<Commit, DataError> {
        let mut fields = self.fields();
        fields.push(("sig".to_owned(), Data::Bytes(signature.to_vec())));
        let bytes = Object::new(fields)?.to_drisl();
        Ok(Commit {
            content: self,
            signature,
            cid: Cid::of(Codec::Drisl, &bytes),
            bytes,
        })
    }

    /// The commit, signed by the signing key that the host holds.
    ///
    /// # Errors
    /// [`CommitError::Data`] as for [`message`](Self::message), and [`CommitError::Sign`] if
    /// the host does not sign.
    pub fn sign_with(self, key: &impl SecretKey) -> Result<Commit, CommitError> {
        let signature = key.sign(Purpose::Commit, &self.message()?);
        Ok(self.sign(signature.map_err(CommitError::Sign)?)?)
    }

    fn fields(&self) -> Vec<(String, Data)> {
        [
            ("did", Data::String(self.did.to_string())),
            ("version", Data::Integer(VERSION)),
            ("data", Data::Link(self.data)),
            ("rev", Data::String(self.rev.to_string())),
            ("prev", self.prev.map_or(Data::Null, Data::Link)),
        ]
        .map(|(name, value)| (name.to_owned(), value))
        .into()
    }
}

impl Commit {
    /// Read the bytes of a commit. This does not check the signature.
    ///
    /// # Errors
    /// [`CommitError`] for a field that is missing, wrong or unknown. The field
    /// `prev` must be there and can be null.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CommitError> {
        let object = Object::from_drisl(bytes, Limits::DEFAULT)?;
        let wrong = |name: &str| CommitError::Field(name.to_owned());
        let known = ["did", "version", "data", "rev", "prev", "sig"];
        if let Some((name, _)) = object
            .entries()
            .iter()
            .find(|(name, _)| !known.contains(&name.as_str()))
        {
            return Err(wrong(name));
        }
        if object.get("version") != Some(&Data::Integer(VERSION)) {
            return Err(wrong("version"));
        }
        let node = |link: &Data| match link {
            Data::Link(cid) if cid.codec() == Codec::Drisl => Some(*cid),
            _ => None,
        };
        let did = object.text("did").and_then(|did| Did::new(did).ok());
        let rev = object.text("rev").and_then(|rev| rev.parse().ok());
        let content = Draft {
            did: did.ok_or_else(|| wrong("did"))?,
            data: object
                .get("data")
                .and_then(node)
                .ok_or_else(|| wrong("data"))?,
            rev: rev.ok_or_else(|| wrong("rev"))?,
            prev: match object.get("prev") {
                Some(Data::Null) => None,
                link => Some(link.and_then(node).ok_or_else(|| wrong("prev"))?),
            },
        };
        let signature = match object.get("sig") {
            Some(Data::Bytes(signature)) => signature.as_slice().try_into().ok(),
            _ => None,
        };
        Ok(Self {
            content,
            signature: signature.ok_or_else(|| wrong("sig"))?,
            bytes: bytes.to_vec(),
            cid: Cid::of(Codec::Drisl, bytes),
        })
    }

    /// What was signed.
    #[must_use]
    pub const fn content(&self) -> &Draft {
        &self.content
    }

    /// The bytes that the identifier covers.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The identifier of the signed commit.
    #[must_use]
    pub const fn cid(&self) -> &Cid {
        &self.cid
    }

    /// Check that the present signing key of `account` signed this commit.
    ///
    /// The commit does not name its key. After a change of the key, an older
    /// commit fails with the present document, and
    /// [`History`](purrack_identity::History) gives the earlier one.
    ///
    /// # Errors
    /// [`CommitError`] for another account, a missing key or a wrong signature.
    pub fn verify(
        &self,
        account: &Identity,
        verify: VerifySignature<'_>,
    ) -> Result<(), CommitError> {
        if self.content.did != *account.did() {
            return Err(CommitError::OtherAccount);
        }
        let key = account.signing_key().ok_or(CommitError::NoSigningKey)?;
        let message = self.content.message()?;
        if key.0.verifies(&message, &self.signature, verify) {
            Ok(())
        } else {
            Err(CommitError::Signature)
        }
    }
}
