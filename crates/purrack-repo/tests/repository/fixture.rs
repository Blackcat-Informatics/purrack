// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The record of the other program, as the tests and the qualification example read it.

use purrack_atproto::{Cid, Did, Limits as DataLimits, Object};
use purrack_identity::{Identity, Network};
use purrack_repo::Repository;
use purrack_repo::car::{Limits, Reader, Writer};
use purrdf_lex::json::{self, Value};

pub(crate) const LIMITS: Limits = Limits {
    max_block_bytes: 1 << 16,
    max_bytes: 1 << 20,
};

/// One commit of the record.
pub(crate) struct Step {
    pub(crate) did: Did,
    pub(crate) identity: Identity,
    pub(crate) signer: String,
    pub(crate) digest: String,
    pub(crate) signature: [u8; 64],
    pub(crate) rev: String,
    pub(crate) data: Cid,
    pub(crate) cid: Cid,
    pub(crate) writes: Vec<(String, Option<Object>)>,
    pub(crate) records: u64,
    /// The whole repository, or nothing if the record leaves it out.
    pub(crate) car: Vec<u8>,
    /// What a server sent of this commit to its subscribers.
    pub(crate) slice: Vec<u8>,
}

impl Step {
    pub(crate) fn read(&self) -> Repository {
        Repository::read(self.car.as_slice(), LIMITS).expect("a repository")
    }
}

pub(crate) fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes().chunks(2).map(|pair| {
        let pair = std::str::from_utf8(pair).expect("digits");
        u8::from_str_radix(pair, 16).expect("a byte")
    });
    digits.collect()
}

pub(crate) fn read_steps(record: &str) -> Vec<Step> {
    let record = json::read(record).expect("JSON");
    let field = |value: &Value, name| {
        let object = value.as_object().expect("an object");
        object.get(name).expect(name).clone()
    };
    let text = |value: &Value, name| field(value, name).as_str().expect(name).to_owned();
    let file = |step: &Value, name| {
        let step = step.as_object().expect("an object");
        let file = step.get(name).and_then(Value::as_str);
        file.map_or_default(unhex)
    };
    let did = Did::new(text(&record, "did")).expect("a DID");
    let commits = field(&record, "commits");
    let steps = commits.as_array().expect("commits").iter().map(|step| {
        let document = json::write_compact(&field(step, "document"));
        let writes = field(step, "writes");
        let writes = writes.as_array().expect("writes").iter().map(|write| {
            let record = match field(write, "record") {
                Value::Null => None,
                record => {
                    let record = json::write_compact(&record);
                    Some(Object::from_json(&record, DataLimits::DEFAULT).expect("a record"))
                }
            };
            (text(write, "path"), record)
        });
        Step {
            did: did.clone(),
            identity: Identity::from_document(&did, &document, Network::Development)
                .expect("a document"),
            signer: text(step, "signer"),
            digest: text(step, "messageSha256"),
            signature: unhex(&text(step, "signature"))
                .try_into()
                .expect("64 bytes"),
            rev: text(step, "rev"),
            data: text(step, "data").parse().expect("a CID"),
            cid: text(step, "commit").parse().expect("a CID"),
            writes: writes.collect(),
            records: field(step, "records").as_u64().expect("a number"),
            car: file(step, "car"),
            slice: file(step, "slice"),
        }
    });
    steps.collect()
}

pub(crate) fn steps() -> [Step; 2] {
    let steps = read_steps(include_str!("../fixture/repository.json"));
    steps.try_into().unwrap_or_else(|_| panic!("two commits"))
}

pub(crate) fn blocks_of(car: &[u8]) -> Vec<(Cid, Vec<u8>)> {
    let reader = Reader::new(car, LIMITS).expect("a header");
    reader.collect::<Result<_, _>>().expect("blocks")
}

pub(crate) fn car(root: Cid, blocks: &[(Cid, Vec<u8>)]) -> Vec<u8> {
    let mut writer = Writer::new(Vec::new(), &[root]).expect("a header");
    for (cid, bytes) in blocks {
        writer.write(cid, bytes).expect("a block");
    }
    writer.into_inner()
}
