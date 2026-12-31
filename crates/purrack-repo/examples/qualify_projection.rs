// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Rebuilds the projection of a repository in a process that shares no memory with the
//! one that wrote it.
//!
//! `write DIR` writes the files. `read DIR FILE`, run as a second process, rebuilds the
//! dataset from `FILE` in `DIR` and compares it with what the writer stated. `rev.car`
//! passes. `omitted.car` fails, because it lacks an applicable record.
//!
//! ```text
//! cargo run --locked -p purrack-repo --features qualification --example qualify_projection -- write DIR
//! cargo run --locked -p purrack-repo --features qualification --example qualify_projection -- read DIR rev.car
//! ```
//!
//! `DIR` must be empty for `write`, and it is created if it is missing. Use a new directory
//! below a directory that Git ignores, such as `.stage/qualify`, and remove it after the
//! last `read`. The run writes less than 1 MiB of synthetic records, checks the last
//! revision only, and takes seconds after the build. No gate runs it.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a failed step stops the example"
)]

#[expect(
    dead_code,
    reason = "the tests use more of the record than this program"
)]
#[path = "../tests/repository/fixture.rs"]
mod fixture;
#[expect(dead_code, reason = "the tests use more of the host than this program")]
#[path = "../tests/repository/host.rs"]
mod host;

use std::collections::BTreeSet;
use std::path::Path;

use purrack_repo::{LabelToken, Repository, RepositoryError, write_repository};

use fixture::{LIMITS, blocks_of, car};
use host::{
    Label, STRING, TERMS, Triple, clean, followed, repository, shown, stored, three_revisions,
    triples,
};

/// Decisions of a host on the last revision, and the paths that stay visible under them.
struct Case {
    name: &'static str,
    labels: &'static [Label<'static>],
    visible: &'static [&'static str],
}

/// A selection, its withdrawal, and two sources that hide one record.
const CASES: [Case; 4] = [
    Case {
        name: "hidden",
        labels: &[("test.cat.note/1", "host", true)],
        visible: &["test.cat.post/1"],
    },
    Case {
        name: "withdrawn",
        labels: &[
            ("test.cat.note/1", "host", true),
            ("test.cat.note/1", "host", false),
        ],
        visible: &["test.cat.note/1", "test.cat.post/1"],
    },
    Case {
        name: "one-source-left",
        labels: &[
            ("test.cat.note/1", "moderation", true),
            ("test.cat.note/1", "policy", true),
            ("test.cat.note/1", "moderation", false),
        ],
        visible: &["test.cat.post/1"],
    },
    Case {
        name: "all-withdrawn",
        labels: &[
            ("test.cat.note/1", "moderation", true),
            ("test.cat.note/1", "policy", true),
            ("test.cat.note/1", "moderation", false),
            ("test.cat.note/1", "policy", false),
        ],
        visible: &["test.cat.note/1", "test.cat.post/1"],
    },
];

/// A label on the note from 1 that its source retracts at 10, and one on the post from 15
/// that expires at 20. The retraction stands first, so the order of the tokens is no help.
const TOKENS: [LabelToken<'static>; 3] = [
    LabelToken {
        source: "moderation",
        subject: "test.cat.note/1",
        value: "spam",
        created: 10,
        negated: true,
        expires: None,
    },
    LabelToken {
        source: "moderation",
        subject: "test.cat.note/1",
        value: "spam",
        created: 1,
        negated: false,
        expires: None,
    },
    LabelToken {
        source: "policy",
        subject: "test.cat.post/1",
        value: "hide",
        created: 15,
        negated: false,
        expires: Some(20),
    },
];

/// Observation times on each side of each of those instants, and the paths then visible.
const OBSERVED: [(i64, &[&str]); 8] = [
    (0, &["test.cat.note/1", "test.cat.post/1"]),
    (1, &["test.cat.post/1"]),
    (9, &["test.cat.post/1"]),
    (10, &["test.cat.note/1", "test.cat.post/1"]),
    (14, &["test.cat.note/1", "test.cat.post/1"]),
    (15, &["test.cat.note/1"]),
    (19, &["test.cat.note/1"]),
    (20, &["test.cat.note/1", "test.cat.post/1"]),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["write", dir] => {
            let dir = Path::new(dir);
            std::fs::create_dir_all(dir).expect("a directory");
            let empty = std::fs::read_dir(dir)
                .expect("a directory")
                .next()
                .is_none();
            assert!(empty, "the directory must be empty");
            write(dir);
        }
        ["read", dir, file] => read(Path::new(dir), file),
        _ => panic!("usage: qualify_projection write DIR | read DIR FILE"),
    }
}

/// Write the last revision, a smaller repository that lacks one applicable record, and the
/// last revision without the block of one record. For the reader to check, also write the
/// digest and paths, the identifier of the withheld block, and the lines that a host holds
/// after it applied the three revisions in turn, for no decisions, for each
/// case and for the labels at each observation time.
fn write(dir: &Path) {
    let revisions = three_revisions();
    let last = &revisions[2];
    let file = write_repository(&last.commit, &last.blocks, Vec::new()).expect("a file");
    std::fs::write(dir.join("rev.car"), file).expect("a write");
    let omitted = repository(&[(
        "test.cat.note/1",
        r#"{"$type": "test.cat.note", "text": "Purr, again."}"#,
    )]);
    let file = write_repository(&omitted.commit, &omitted.blocks, Vec::new()).expect("a file");
    std::fs::write(dir.join("omitted.car"), file).expect("a write");
    let digest = hex(stored(&last.project(&TERMS).expect("a projection"), |_| ()).1);
    let mut expected = digest;
    expected.push('\n');
    for view in last.records().expect("records") {
        expected.push_str(&view.path);
        expected.push('\n');
    }
    std::fs::write(dir.join("expected.txt"), expected).expect("a write");
    let states = followed(&revisions);
    let follower = states.last().expect("a state");
    let lines = spelled(&shown(follower, &[]));
    std::fs::write(dir.join("incremental.txt"), lines).expect("a write");
    for case in &CASES {
        let lines = spelled(&shown(follower, case.labels));
        std::fs::write(dir.join(format!("{}.txt", case.name)), lines).expect("a write");
    }
    for (observed, _) in OBSERVED {
        let fold = follower.project_visible(&TERMS, &TOKENS, observed);
        let lines = spelled(&triples(&fold.expect("a projection")));
        std::fs::write(dir.join(format!("observed-{observed}.txt")), lines).expect("a write");
    }
    let withheld = last.records().expect("records")[0].record;
    let whole = write_repository(&last.commit, &last.blocks, Vec::new()).expect("a file");
    let mut blocks = blocks_of(&whole);
    blocks.retain(|(cid, _)| *cid != withheld);
    let file = car(*last.commit.cid(), &blocks);
    std::fs::write(dir.join("withheld.car"), file).expect("a write");
    std::fs::write(dir.join("withheld.txt"), format!("{withheld:?}")).expect("a write");
}

/// Rebuild from one file of the writer and compare with what the writer stated. Only the
/// files of the directory cross from the writer.
fn read(dir: &Path, name: &str) {
    let bytes = std::fs::read(dir.join(name)).expect("a read");
    let expected = std::fs::read_to_string(dir.join("expected.txt")).expect("a read");
    let mut lines = expected.lines();
    let digest = lines.next().expect("a digest");
    let paths: BTreeSet<&str> = lines.collect();
    let repo = Repository::read(bytes.as_slice(), LIMITS).expect("a repository");
    let fold = repo.project(&TERMS).expect("a projection");
    // Coverage first: every applicable record of the expected set is in the dataset, and no
    // other. An omitted record is reported here, before the digest is compared.
    let held: BTreeSet<String> = triples(&fold)
        .into_iter()
        .filter(|line| line.1 == TERMS.path)
        .map(|line| line.2.trim_end_matches(&format!("^^{STRING}")).to_owned())
        .collect();
    let held: BTreeSet<&str> = held.iter().map(String::as_str).collect();
    assert_eq!(held, paths, "every applicable record is covered");
    assert_eq!(
        hex(stored(&fold, |_| ()).1),
        digest,
        "the digest of the clean rebuild"
    );
    let incremental = std::fs::read_to_string(dir.join("incremental.txt")).expect("a read");
    assert_eq!(
        spelled(&clean(&repo, &[])),
        incremental,
        "the lines of the incremental reader"
    );
    qualify_decisions(&repo, dir);
    qualify_labels(&repo, dir);
    qualify_withheld(dir);
}

/// Each case gives the visible paths that it states, and the writer's incremental lines.
fn qualify_decisions(repo: &Repository, dir: &Path) {
    for case in &CASES {
        let view = clean(repo, case.labels);
        assert_eq!(paths(&view), case.visible, "{}", case.name);
        let file = dir.join(format!("{}.txt", case.name));
        let incremental = std::fs::read_to_string(file).expect("a read");
        assert_eq!(spelled(&view), incremental, "{}", case.name);
    }
}

/// At each observation time the labels give the visible paths that it states, and the lines
/// of the writer's follower.
fn qualify_labels(repo: &Repository, dir: &Path) {
    for (observed, visible) in OBSERVED {
        let fold = repo.project_visible(&TERMS, &TOKENS, observed);
        let view = triples(&fold.expect("a projection"));
        assert_eq!(paths(&view), visible, "at {observed}");
        let file = dir.join(format!("observed-{observed}.txt"));
        let incremental = std::fs::read_to_string(file).expect("a read");
        assert_eq!(spelled(&view), incremental, "at {observed}");
    }
}

/// The paths of the records in a view.
fn paths(view: &BTreeSet<Triple>) -> Vec<&str> {
    let paths = view.iter().filter(|line| line.1 == TERMS.path);
    paths
        .map(|line| line.2.trim_end_matches(&format!("^^{STRING}")))
        .collect()
}

/// A file that lacks the block of one record is refused, and the refusal names that block.
fn qualify_withheld(dir: &Path) {
    let bytes = std::fs::read(dir.join("withheld.car")).expect("a read");
    let named = std::fs::read_to_string(dir.join("withheld.txt")).expect("a read");
    let read = Repository::read(bytes.as_slice(), LIMITS);
    assert!(
        matches!(&read, Err(RepositoryError::Missing(cid)) if format!("{cid:?}") == named),
        "a withheld record is refused"
    );
}

/// The lines of a view as text, one to a line, in the order of the set.
fn spelled(view: &BTreeSet<Triple>) -> String {
    let lines: Vec<String> = view.iter().map(|line| format!("{line:?}")).collect();
    lines.join("\n")
}

/// The lowercase hexadecimal spelling of a digest.
fn hex(digest: [u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for byte in digest {
        write!(out, "{byte:02x}").expect("a digit");
    }
    out
}
