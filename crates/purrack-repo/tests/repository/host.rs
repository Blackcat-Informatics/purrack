// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A host that projects revisions in turn, and the fixtures that the tests and the
//! qualification example share.

use std::collections::{BTreeMap, BTreeSet};

use purrack_atproto::{Cid, Codec, Limits as DataLimits, Object, Tid};
use purrack_repo::{BlockMap, Repository, RepositoryError, Tree, Vocabulary, write_repository};
use purrdf_core::canonical_labelling::{LabellingCapacity, Limit};
use purrdf_gts::v2::snapshot::ProjectionVariant;
use purrdf_gts::v2::{
    Line, RdfFold, RdfGraph, ReadGraph, ReadLimits, SegmentWriter, Term, TermId, read_with_limits,
};

use super::fixture::{LIMITS, steps};

pub(crate) const TERMS: Vocabulary<'static> = Vocabulary {
    base: "https://data.test/",
    account: "https://terms.test/account",
    revision: "https://terms.test/revision",
    tree_root: "https://terms.test/treeRoot",
    record: "https://terms.test/record",
    uri: "https://terms.test/uri",
    path: "https://terms.test/path",
    content: "https://terms.test/content",
    member: "https://terms.test/member",
    name: "https://terms.test/name",
    index: "https://terms.test/index",
    value: "https://terms.test/value",
    link: "https://terms.test/link",
    kind: "https://terms.test/kind",
    object: "https://terms.test/Object",
    array: "https://terms.test/Array",
    null: "https://terms.test/Null",
};

/// A post with a facet, a repeated tag, a quote of an old version and unknown fields.
pub(crate) const POST: &str = r#"{
    "$type": "test.cat.post", "text": "Miau, señor 🐈", "tags": ["cat", "cat", "nap"],
    "facets": [{"index": {"byteStart": 6, "byteEnd": 12}, "features": []}],
    "quote": {"uri": "at://did:web:cat.test/test.cat.post/0",
        "cid": "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a"},
    "gone": null, "empty": {}, "seen": false, "low": -9223372036854775808,
    "a/b %#é": "an odd name", "a": {"b %#é": "the same name in parts"},
    "key": {"$bytes": "2CoA"},
    "ref": {"$link": "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a"}
}"#;

/// An unsigned stand-in for a repository of these records.
pub(crate) fn repository(records: &[(&str, &str)]) -> Repository {
    let [first, _] = steps();
    let mut blocks = BlockMap::default();
    let mut tree = Tree::default();
    for (path, record) in records {
        let record = Object::from_json(record, DataLimits::DEFAULT).expect("a record");
        let record = blocks.insert(Codec::Drisl, record.to_drisl());
        tree.insert(path.as_bytes(), record, &blocks)
            .expect("a tree");
    }
    let mut content = first.read().commit.content().clone();
    content.data = tree.save(&mut blocks).expect("a tree");
    let commit = content.sign(first.signature).expect("a commit");
    let file = write_repository(&commit, &blocks, Vec::new()).expect("a file");
    Repository::read(file.as_slice(), LIMITS).expect("a repository")
}

/// The dataset of a GTS file of the second generation.
pub(crate) fn graph(file: &[u8]) -> Result<RdfGraph<'_>, String> {
    match read_with_limits(file, ReadLimits::default()) {
        Ok(ReadGraph::Second(graph)) => Ok(graph),
        Ok(_) => Err("a file of another generation".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

/// Put a dataset through a GTS file. This gives the dataset that the file holds and its
/// digest, which the order of its lines does not change. The digest compares public
/// content. It authenticates nothing.
pub(crate) fn stored<T>(fold: &RdfFold, read: impl FnOnce(&RdfFold) -> T) -> (T, [u8; 32]) {
    let mut writer = SegmentWriter::new(Vec::new()).expect("a segment");
    writer.add_rdf(fold).expect("a dataset");
    let state = writer.add_commit().expect("a commit");
    let file = writer.into_inner();
    let snapshot = graph(&file)
        .expect("a file")
        .snapshot_projection(
            state,
            ProjectionVariant::Visible,
            Limit::new(1 << 24),
            &mut LabellingCapacity::new(1 << 24, 1 << 26),
        )
        .expect("a snapshot");
    (read(snapshot.import()), *snapshot.dataset_digest())
}

/// The IRI of a commit, a tree root or a content version.
pub(crate) fn name(cid: &Cid) -> String {
    format!("{}{cid}", TERMS.base)
}

/// A line as its three texts: IRIs as they are, literals with their datatype.
pub(crate) type Triple = (String, String, String);

pub(crate) const STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

pub(crate) fn text(fold: &RdfFold, id: TermId) -> String {
    match fold.term(id) {
        Some(Term::Iri(iri)) => iri.to_string(),
        Some(Term::Typed { lexical, datatype }) => format!("{lexical}^^{}", text(fold, *datatype)),
        other => panic!("not an IRI or a literal: {other:?}"),
    }
}

pub(crate) fn triples(fold: &RdfFold) -> BTreeSet<Triple> {
    fold.lines()
        .map(|line| match line {
            Line::Quad([subject, predicate, object], None) => (
                text(fold, subject),
                text(fold, predicate),
                text(fold, object),
            ),
            other => panic!("not a line of the default graph: {other:?}"),
        })
        .collect()
}

/// A host decision about one record, from one source: `true` for a label that hides it,
/// `false` for its withdrawal. Each source's last decision on a record stands, and the
/// record is hidden while any source still hides it, so withdrawing one label does not
/// show a record that another source hides.
pub(crate) type Label<'a> = (&'a str, &'a str, bool);

pub(crate) fn admitted(labels: &[Label<'_>], path: &str) -> bool {
    let mut latest = BTreeMap::new();
    for (label, source, hidden) in labels {
        if *label == path {
            latest.insert(*source, *hidden);
        }
    }
    !latest.values().any(|hidden| *hidden)
}

/// The lines of a record that the dataset reaches from its own node.
pub(crate) fn reachable(lines: &BTreeSet<Triple>, root: &str) -> BTreeSet<Triple> {
    let mut seen = BTreeSet::from([root.to_owned()]);
    let mut todo = vec![root.to_owned()];
    let mut out = BTreeSet::new();
    while let Some(node) = todo.pop() {
        for line in lines.iter().filter(|line| line.0 == node) {
            out.insert(line.clone());
            if seen.insert(line.2.clone()) {
                todo.push(line.2.clone());
            }
        }
    }
    out
}

/// The dataset that a clean rebuild gives for one revision and the decisions of the host.
pub(crate) fn clean(repo: &Repository, labels: &[Label<'_>]) -> BTreeSet<Triple> {
    let fold = repo
        .project_selected(&TERMS, |view| admitted(labels, &view.path))
        .expect("a projection");
    triples(&fold)
}

/// The state of an incremental reader: the last revision it applied in full, the commit
/// lines and each record's own lines. A record keeps its lines while its content version
/// stays the same, so only a changed record is projected again.
#[derive(Default)]
pub(crate) struct Mirror {
    /// The index of the last revision applied in full, or `None` before the first one.
    pub(crate) applied: Option<usize>,
    /// How many record projections the reader has run, so a test can see what it reuses.
    pub(crate) projected: usize,
    commit: String,
    head: BTreeSet<Triple>,
    /// For each path: its content version, its node and its own lines.
    records: BTreeMap<String, (Cid, String, BTreeSet<Triple>)>,
}

impl Mirror {
    /// Apply revision `index`, or refuse it. A refused revision changes nothing.
    pub(crate) fn advance(
        &mut self,
        index: usize,
        read: Result<Repository, RepositoryError>,
    ) -> Result<(), String> {
        let repo = read.map_err(|error| format!("{error:?}"))?;
        let did = repo.commit.content().did.clone();
        let commit = name(repo.commit.cid());
        let fold = repo
            .project_selected(&TERMS, |_| false)
            .map_err(|error| format!("{error:?}"))?;
        let head = triples(&fold);
        let views = repo.records().map_err(|error| format!("{error:?}"))?;
        let mut records = BTreeMap::new();
        let mut projected = 0;
        for view in views {
            let node = format!("{}{did}/{}", TERMS.base, view.path);
            // A cached record is reused only for the same content version and the same node.
            let kept = self
                .records
                .get(&view.path)
                .filter(|(cid, known, _)| *cid == view.record && *known == node)
                .map(|(_, _, lines)| lines.clone());
            let lines = if let Some(lines) = kept {
                lines
            } else {
                projected += 1;
                let fold = repo
                    .project_selected(&TERMS, |found| found.path == view.path)
                    .map_err(|error| format!("{error:?}"))?;
                reachable(&triples(&fold), &node)
            };
            records.insert(view.path, (view.record, node, lines));
        }
        self.projected += projected;
        self.applied = Some(index);
        self.commit = commit;
        self.head = head;
        self.records = records;
        Ok(())
    }

    /// The dataset for the decisions given now, on the applied revision, or `None` before
    /// any revision is applied. It is computed from the decisions at each call, so a
    /// cached record cannot keep a hidden one.
    pub(crate) fn view(
        &self,
        labels: &[Label<'_>],
        hidden: &BTreeSet<&str>,
    ) -> Option<BTreeSet<Triple>> {
        self.applied?;
        let mut out = self.head.clone();
        for (path, (_, node, lines)) in &self.records {
            if admitted(labels, path) && !hidden.contains(path.as_str()) {
                out.extend(lines.iter().cloned());
                out.insert((self.commit.clone(), TERMS.record.to_owned(), node.clone()));
            }
        }
        Some(out)
    }

    /// The view of an applied revision. A test that has applied one calls this.
    pub(crate) fn shown(&self, labels: &[Label<'_>]) -> BTreeSet<Triple> {
        self.view(labels, &BTreeSet::new())
            .expect("an applied revision")
    }

    /// How many revisions the head, at index `head`, is ahead of the one applied. Before
    /// any revision is applied, every revision up to the head is pending.
    pub(crate) fn lag(&self, head: usize) -> usize {
        self.applied.map_or(head + 1, |applied| head - applied)
    }
}

/// The same records as `repo`, signed at another revision, so that each revision of a test
/// has its own identifier.
pub(crate) fn at_revision(repo: &Repository, micros: u64) -> Repository {
    let [first, _] = steps();
    let mut content = repo.commit.content().clone();
    content.rev = Tid::new(micros, 0).expect("a revision");
    let commit = content.sign(first.signature).expect("a commit");
    let file = write_repository(&commit, &repo.blocks, Vec::new()).expect("a file");
    Repository::read(file.as_slice(), LIMITS).expect("a repository")
}

/// Three revisions of one account: a first, a change to one record, and a deletion.
pub(crate) fn three_revisions() -> [Repository; 3] {
    let note = r#"{"$type": "test.cat.note", "text": "Purr."}"#;
    let changed = r#"{"$type": "test.cat.note", "text": "Purr, again."}"#;
    let other = r#"{"$type": "test.cat.note", "text": "Meow."}"#;
    [
        at_revision(
            &repository(&[
                ("test.cat.note/1", note),
                ("test.cat.note/2", other),
                ("test.cat.post/1", POST),
            ]),
            1,
        ),
        // A change to one record, and the other records left as they were.
        at_revision(
            &repository(&[
                ("test.cat.note/1", changed),
                ("test.cat.note/2", other),
                ("test.cat.post/1", POST),
            ]),
            2,
        ),
        // A deletion, and no other change.
        at_revision(
            &repository(&[("test.cat.note/1", changed), ("test.cat.post/1", POST)]),
            3,
        ),
    ]
}
