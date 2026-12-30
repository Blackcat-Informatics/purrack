// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Version 1 of the CAR format: a list of root identifiers, then blocks.

use core::fmt;
use std::io::{self, BufReader, Read, Write};

use purrack_atproto::{Cid, Data, DataError, Object};

/// The most bytes of a header.
const MAX_HEADER_BYTES: u64 = 64 * 1024;

/// The most bytes of an identifier of any kind.
const MAX_CID_BYTES: u64 = 128;

/// How much of a file is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes of one block.
    pub max_block_bytes: usize,
    /// The most bytes of the whole file.
    pub max_bytes: u64,
}

/// Why a CAR file cannot be read further.
#[derive(Debug)]
#[non_exhaustive]
pub enum CarError {
    /// The source failed, or it ended within an item.
    Io(io::Error),
    /// The file or a block is longer than its limit.
    TooLong,
    /// A length is not in its shortest form, or an item is shorter than its
    /// identifier.
    Framing,
    /// The header is not one of version 1 with identifiers of the protocol.
    Header,
    /// The bytes of a block are not those of this identifier.
    Corrupt(Cid),
    /// The header cannot be written.
    Data(DataError),
}

impl fmt::Display for CarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(_) => f.write_str("the CAR file cannot be read or written"),
            Self::TooLong => f.write_str("the CAR file or a block in it is too long"),
            Self::Framing => f.write_str("an item of the CAR file has a wrong length"),
            Self::Header => f.write_str("the header is not one of a CAR file of version 1"),
            Self::Corrupt(cid) => write!(f, "the bytes of the block {cid} differ"),
            Self::Data(_) => f.write_str("the header cannot be encoded"),
        }
    }
}

impl core::error::Error for CarError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Data(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for CarError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Reads one block after another, each checked against its identifier.
///
/// Blocks come in any order and can repeat. The format has no end mark, so a
/// file that was cut between two blocks reads as complete. An error ends the
/// enumeration.
#[derive(Debug)]
pub struct Reader<R> {
    source: io::Take<BufReader<R>>,
    limits: Limits,
    roots: Vec<Cid>,
    skipped: u64,
    ended: bool,
}

impl<R: Read> Reader<R> {
    /// Read the header. The reader has a buffer of its own.
    ///
    /// # Errors
    /// [`CarError`] for a header that is not one of version 1.
    pub fn new(source: R, limits: Limits) -> Result<Self, CarError> {
        let mut reader = Self {
            source: BufReader::new(source).take(limits.max_bytes),
            limits,
            roots: Vec::new(),
            skipped: 0,
            ended: false,
        };
        let length = reader.length()?.ok_or(CarError::Header)?;
        if length > MAX_HEADER_BYTES {
            return Err(CarError::TooLong);
        }
        let header = reader.bytes(length)?;
        reader.roots = read_header(&header).ok_or(CarError::Header)?;
        Ok(reader)
    }

    /// The identifiers in the header. The first one is that of the commit. They
    /// are a claim of the file, which can lack their blocks.
    #[must_use]
    pub fn roots(&self) -> &[Cid] {
        &self.roots
    }

    /// The number of blocks passed over so far because the protocol has no such
    /// identifiers. No valid commit or node refers to them.
    #[must_use]
    pub const fn skipped(&self) -> u64 {
        self.skipped
    }

    fn read_block(&mut self) -> Result<Option<(Cid, Vec<u8>)>, CarError> {
        while let Some(length) = self.length()? {
            let limit = u64::try_from(self.limits.max_block_bytes).unwrap_or(u64::MAX);
            if length > limit.saturating_add(MAX_CID_BYTES) {
                return Err(CarError::TooLong);
            }
            let mut bytes = self.bytes(length)?;
            let size = cid_length(&bytes).ok_or(CarError::Framing)?;
            let content = bytes.split_off(size);
            if content.len() > self.limits.max_block_bytes {
                return Err(CarError::TooLong);
            }
            let Ok(cid) = Cid::from_bytes(&bytes) else {
                self.skipped += 1;
                continue;
            };
            if Cid::of(cid.codec(), &content) != cid {
                return Err(CarError::Corrupt(cid));
            }
            return Ok(Some((cid, content)));
        }
        Ok(None)
    }

    /// The length of the next item, or `None` at the end of the file.
    fn length(&mut self) -> Result<Option<u64>, CarError> {
        let mut length = 0_u64;
        for place in 0..9 {
            let Some(byte) = self.source.by_ref().bytes().next().transpose()? else {
                if self.source.limit() == 0 {
                    return self.at_limit(place);
                }
                return if place == 0 {
                    Ok(None)
                } else {
                    Err(io::Error::from(io::ErrorKind::UnexpectedEof).into())
                };
            };
            length |= u64::from(byte & 0x7F) << (7 * place);
            if byte & 0x80 == 0 {
                let shortest = place == 0 || byte != 0;
                return shortest.then_some(Some(length)).ok_or(CarError::Framing);
            }
        }
        Err(CarError::Framing)
    }

    /// Tell the end of the file from the limit of its length.
    fn at_limit(&mut self, place: u32) -> Result<Option<u64>, CarError> {
        self.source.set_limit(1);
        let ended = self.source.by_ref().bytes().next().transpose()?.is_none();
        self.source.set_limit(0);
        if ended && place == 0 {
            Ok(None)
        } else {
            Err(CarError::TooLong)
        }
    }

    fn bytes(&mut self, length: u64) -> Result<Vec<u8>, CarError> {
        if length > self.source.limit() {
            return Err(CarError::TooLong);
        }
        // The buffer grows with what arrives and not with what is claimed.
        let mut bytes = Vec::new();
        self.source.by_ref().take(length).read_to_end(&mut bytes)?;
        if u64::try_from(bytes.len()).is_ok_and(|read| read == length) {
            Ok(bytes)
        } else {
            Err(io::Error::from(io::ErrorKind::UnexpectedEof).into())
        }
    }
}

impl<R: Read> Iterator for Reader<R> {
    type Item = Result<(Cid, Vec<u8>), CarError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ended {
            return None;
        }
        let block = self.read_block().transpose();
        self.ended = !matches!(block, Some(Ok(_)));
        block
    }
}

fn read_header(bytes: &[u8]) -> Option<Vec<Cid>> {
    let header = Object::from_drisl(bytes, purrack_atproto::Limits::DEFAULT).ok()?;
    let (Data::Integer(1), Data::Array(roots)) = (header.get("version")?, header.get("roots")?)
    else {
        return None;
    };
    let roots = roots.iter().map(|root| match root {
        Data::Link(cid) => Some(*cid),
        _ => None,
    });
    roots.collect()
}

/// The length of the identifier that starts `bytes`, of any codec and hash.
fn cid_length(bytes: &[u8]) -> Option<usize> {
    // Version 0 is a bare SHA-256 multihash.
    if bytes.starts_with(&[0x12, 0x20]) {
        return (bytes.len() >= 34).then_some(34);
    }
    let mut at = 0;
    let mut number = || {
        let start = at;
        let rest = bytes.get(start..start + 9).or_else(|| bytes.get(start..))?;
        let mut value = 0_u64;
        for (place, byte) in rest.iter().enumerate() {
            value |= u64::from(byte & 0x7F) << (7 * place);
            at += 1;
            if byte & 0x80 == 0 {
                return Some((value, at));
            }
        }
        None
    };
    let (version, _) = number()?;
    let (_codec, _) = number()?;
    let (_hash, _) = number()?;
    let (digest, end) = number()?;
    let end = end.checked_add(usize::try_from(digest).ok()?)?;
    (version == 1 && end <= bytes.len()).then_some(end)
}

/// Writes blocks after a header.
#[derive(Debug)]
pub struct Writer<W> {
    sink: W,
}

impl<W: Write> Writer<W> {
    /// Write the header with these roots, the commit first.
    ///
    /// # Errors
    /// [`CarError`] if the sink fails.
    pub fn new(mut sink: W, roots: &[Cid]) -> Result<Self, CarError> {
        let roots = roots.iter().map(|root| Data::Link(*root)).collect();
        let header = Object::new(vec![
            ("roots".to_owned(), Data::Array(roots)),
            ("version".to_owned(), Data::Integer(1)),
        ]);
        let header = header.map_err(CarError::Data)?.to_drisl();
        write_length(&mut sink, header.len())?;
        sink.write_all(&header)?;
        Ok(Self { sink })
    }

    /// Write one block.
    ///
    /// # Errors
    /// [`CarError`] if the bytes are not those of `cid` or the sink fails.
    pub fn write(&mut self, cid: &Cid, bytes: &[u8]) -> Result<(), CarError> {
        if Cid::of(cid.codec(), bytes) != *cid {
            return Err(CarError::Corrupt(*cid));
        }
        let name = cid.to_bytes();
        write_length(&mut self.sink, name.len() + bytes.len())?;
        self.sink.write_all(&name)?;
        self.sink.write_all(bytes)?;
        Ok(())
    }

    /// Return the sink. This does not flush it.
    pub fn into_inner(self) -> W {
        self.sink
    }
}

fn write_length(sink: &mut impl Write, mut length: usize) -> io::Result<()> {
    loop {
        let low = length.to_le_bytes()[0] & 0x7F;
        length >>= 7;
        if length == 0 {
            return sink.write_all(&[low]);
        }
        sink.write_all(&[low | 0x80])?;
    }
}
