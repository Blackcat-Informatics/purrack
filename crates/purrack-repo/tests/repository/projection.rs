// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The records of a repository as RDF, in synthetic terms.

use std::collections::{BTreeMap, BTreeSet};

use purrack_atproto::{Cid, Codec, Data, Limits as DataLimits, Object};
use purrack_repo::car::{Reader as CarReader, Writer};
use purrack_repo::{
    BlockMap, ProjectionError, RecordView, Repository, RepositoryError, Tree, Vocabulary,
    write_repository,
};
use purrdf_core::canonical_labelling::{LabellingCapacity, Limit};
use purrdf_gts::v2::snapshot::ProjectionVariant;
use purrdf_gts::v2::{Line, RdfFold, SegmentWriter, Term, TermId};

use super::store::graph;
use super::{LIMITS, blocks_of, car, steps, unhex};

const TERMS: Vocabulary<'static> = Vocabulary {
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
const POST: &str = r#"{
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
fn repository(records: &[(&str, &str)]) -> Repository {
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

/// Put the projection of `repo` through a GTS file. This gives the dataset that the
/// file holds and its digest, which the order of its lines does not change.
fn stored<T>(repo: &Repository, read: impl FnOnce(&RdfFold) -> T) -> (T, [u8; 32]) {
    let fold = repo.project(&TERMS).expect("a projection");
    let mut writer = SegmentWriter::new(Vec::new()).expect("a segment");
    writer.add_rdf(&fold).expect("a dataset");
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
fn name(cid: &Cid) -> String {
    format!("{}{cid}", TERMS.base)
}

/// The objects of a dataset by subject and predicate.
struct Reader<'a> {
    fold: &'a RdfFold,
    lines: BTreeMap<(&'a str, &'a str), Vec<TermId>>,
}

impl<'a> Reader<'a> {
    fn new(fold: &'a RdfFold) -> Self {
        let mut reader = Self {
            fold,
            lines: BTreeMap::new(),
        };
        for line in fold.lines() {
            let Line::Quad([subject, predicate, object], None) = line else {
                panic!("not a line of the default graph: {line:?}");
            };
            let key = (reader.iri(subject), reader.iri(predicate));
            assert!(purrdf_iri::parse(key.0).is_ok(), "{}", key.0);
            reader.lines.entry(key).or_default().push(object);
        }
        reader
    }

    fn iri(&self, id: TermId) -> &'a str {
        match self.fold.term(id) {
            Some(Term::Iri(iri)) => iri,
            other => panic!("a term that is not an IRI: {other:?}"),
        }
    }

    fn all(&self, node: &'a str, predicate: &'a str) -> &[TermId] {
        self.lines
            .get(&(node, predicate))
            .map_or(&[], Vec::as_slice)
    }

    fn one(&self, node: &'a str, predicate: &'a str) -> Option<TermId> {
        match self.all(node, predicate) {
            [] => None,
            [one] => Some(*one),
            more => panic!("{} objects of one predicate", more.len()),
        }
    }

    fn literal(&self, node: &'a str, predicate: &'a str) -> Option<Data> {
        let Some(Term::Typed { lexical, datatype }) = self.fold.term(self.one(node, predicate)?)
        else {
            panic!("a node that is not a literal");
        };
        let datatype = self.iri(*datatype);
        Some(match datatype.rsplit('#').next() {
            Some("string") => Data::String(lexical.to_string()),
            Some("integer") => Data::Integer(lexical.parse().expect("an integer")),
            Some("boolean") => Data::Bool(lexical == "true"),
            Some("hexBinary") => Data::Bytes(unhex(lexical)),
            _ => panic!("a datatype that the test does not read"),
        })
    }

    /// Build the value of `node` again from its lines alone.
    fn value(&self, node: &'a str) -> Data {
        if let Some(value) = self.literal(node, TERMS.value) {
            return value;
        }
        if let Some(target) = self.one(node, TERMS.link) {
            let cid = self.iri(target).strip_prefix(TERMS.base).expect("a CID");
            return Data::Link(cid.parse().expect("a CID"));
        }
        let kind = self.iri(self.one(node, TERMS.kind).expect("a kind"));
        let members = self.all(node, TERMS.member).iter().map(|id| self.iri(*id));
        if kind == TERMS.null {
            Data::Null
        } else if kind == TERMS.object {
            let fields = members.map(|field| match self.literal(field, TERMS.name) {
                Some(Data::String(name)) => (name, self.value(field)),
                other => panic!("a field without a name: {other:?}"),
            });
            Data::Object(Object::new(fields.collect()).expect("an object"))
        } else {
            assert_eq!(kind, TERMS.array);
            let items = members.map(|item| match self.literal(item, TERMS.index) {
                Some(Data::Integer(index)) => (index, self.value(item)),
                other => panic!("an item without an index: {other:?}"),
            });
            let items: BTreeMap<_, _> = items.collect();
            Data::Array(items.into_values().collect())
        }
    }
}

#[test]
fn a_dataset_holds_each_record_whole() {
    // The first and last records have the same content, so they share its node.
    let note = r#"{"$type": "test.cat.note", "text": "Purr."}"#;
    let repo = repository(&[
        ("test.cat.note/1", note),
        ("test.cat.post/1", POST),
        ("test.unknown.thing/1", note),
    ]);
    let content = repo.commit.content();
    let commit = name(repo.commit.cid());
    let text = |text: &str| Some(Data::String(text.to_owned()));
    stored(&repo, |fold| {
        let reader = Reader::new(fold);
        let mut subjects = reader.lines.keys().map(|(node, _)| *node);
        let commit = subjects.find(|node| *node == commit).expect("the commit");
        assert_eq!(
            reader.literal(commit, TERMS.account),
            text(content.did.as_str())
        );
        assert_eq!(
            reader.literal(commit, TERMS.revision),
            text(&content.rev.to_string())
        );
        let found = reader.one(commit, TERMS.tree_root).expect("a root");
        assert_eq!(reader.iri(found), name(&content.data));

        let nodes = reader.all(commit, TERMS.record).iter();
        let nodes: BTreeSet<_> = nodes.map(|id| reader.iri(*id)).collect();
        let views = repo.records().expect("records");
        assert_eq!(nodes.len(), views.len());
        for (node, view) in nodes.into_iter().zip(&views) {
            assert_eq!(node, format!("{}{}/{}", TERMS.base, content.did, view.path));
            assert_eq!(reader.literal(node, TERMS.uri), text(&view.uri.to_string()));
            assert_eq!(reader.literal(node, TERMS.path), text(&view.path));
            let version = reader.iri(reader.one(node, TERMS.content).expect("a version"));
            assert_eq!(version, name(&view.record));
            assert_eq!(reader.value(version), Data::Object(view.value.clone()));
        }
    });
}

#[test]
fn the_digest_follows_the_records_and_not_the_order_of_the_file() {
    let [first, _] = steps();
    let mut blocks = blocks_of(&first.car);
    blocks.reverse();
    let reversed = Repository::read(car(first.cid, &blocks).as_slice(), LIMITS);
    let digest = |repo: &Repository| stored(repo, |_| ()).1;
    assert_eq!(digest(&first.read()), digest(&reversed.expect("a file")));

    // Each of these datasets differs from all others.
    let changes = [
        ("\"gone\": null, ", ""),
        ("[\"cat\", \"cat\", \"nap\"]", "[\"cat\", \"nap\"]"),
        ("[\"cat\", \"cat\", \"nap\"]", "[\"cat\", \"nap\", \"cat\"]"),
        ("\"byteEnd\": 12", "\"byteEnd\": 13"),
        ("\"empty\": {}", "\"empty\": []"),
    ];
    let mut digests = BTreeSet::from([digest(&repository(&[("test.cat.post/1", POST)]))]);
    for (from, to) in changes {
        assert!(POST.contains(from), "{from}");
        let post = POST.replace(from, to);
        assert!(
            digests.insert(digest(&repository(&[("test.cat.post/1", &post)]))),
            "{from}"
        );
    }
}

#[test]
fn a_vocabulary_that_loses_a_difference_is_refused() {
    let repo = steps()[0].read();
    let refused = [
        (
            "base",
            Vocabulary {
                base: "https://data.test",
                ..TERMS
            },
        ),
        (
            "base",
            Vocabulary {
                base: "https://data.test/#/",
                ..TERMS
            },
        ),
        (
            "base",
            Vocabulary {
                base: "data/",
                ..TERMS
            },
        ),
        (
            "uri",
            Vocabulary {
                uri: "uri",
                ..TERMS
            },
        ),
        (
            "link",
            Vocabulary {
                link: TERMS.value,
                ..TERMS
            },
        ),
        (
            "null",
            Vocabulary {
                null: TERMS.object,
                ..TERMS
            },
        ),
    ];
    for (entry, vocabulary) in refused {
        match repo.project(&vocabulary) {
            Err(ProjectionError::Vocabulary(name)) => assert_eq!(name, entry),
            other => panic!("{entry}: {other:?}"),
        }
    }
}

/// A line as its three texts: IRIs as they are, literals with their datatype.
type Triple = (String, String, String);

fn text(fold: &RdfFold, id: TermId) -> String {
    match fold.term(id) {
        Some(Term::Iri(iri)) => iri.to_string(),
        Some(Term::Typed { lexical, datatype }) => format!("{lexical}^^{}", text(fold, *datatype)),
        other => panic!("not an IRI or a literal: {other:?}"),
    }
}

fn triples(fold: &RdfFold) -> BTreeSet<Triple> {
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

#[test]
fn a_dataset_that_omits_a_record_fails_coverage_though_each_included_line_verifies() {
    let note = r#"{"$type": "test.cat.note", "text": "Purr."}"#;
    let full = repository(&[("test.cat.note/1", note), ("test.cat.post/1", POST)]);
    let partial = repository(&[("test.cat.note/1", note)]);
    let did = full.commit.content().did.as_str().to_owned();
    let record = |path: &str| format!("{}{did}/{path}", TERMS.base);
    let commit = |repo: &Repository| format!("{}{}", TERMS.base, repo.commit.cid());
    let full_lines = triples(&full.project(&TERMS).expect("a projection"));
    let partial_lines = triples(&partial.project(&TERMS).expect("a projection"));

    // Coverage: the commit reaches two records in the full repository, and one in the partial.
    let reached = |lines: &BTreeSet<Triple>, commit: &str| -> BTreeSet<String> {
        lines
            .iter()
            .filter(|(s, p, _)| s == commit && p == TERMS.record)
            .map(|(_, _, o)| o.clone())
            .collect()
    };
    assert_eq!(
        reached(&full_lines, &commit(&full)),
        BTreeSet::from([record("test.cat.note/1"), record("test.cat.post/1")])
    );
    assert_eq!(
        reached(&partial_lines, &commit(&partial)),
        BTreeSet::from([record("test.cat.note/1")])
    );

    // Each line about a record that the partial holds is one that the full holds, so each
    // included triple verifies. The omission shows only in the coverage above.
    let about_records = |lines: &BTreeSet<Triple>, commit: &str| -> BTreeSet<Triple> {
        lines.iter().filter(|t| t.0 != commit).cloned().collect()
    };
    let included = about_records(&partial_lines, &commit(&partial));
    assert!(included.is_subset(&about_records(&full_lines, &commit(&full))));
    assert!(
        full_lines
            .iter()
            .any(|(s, _, _)| s.starts_with(&record("test.cat.post/1"))),
        "the omitted record has lines in the full dataset"
    );
    assert!(
        !partial_lines
            .iter()
            .any(|(s, _, _)| s.starts_with(&record("test.cat.post/1"))),
    );

    // The public content comparison sees the omission as a different dataset.
    assert_ne!(stored(&full, |_| ()).1, stored(&partial, |_| ()).1);
}

#[test]
fn an_audience_projects_only_its_records_and_a_withheld_block_is_refused() {
    let note = r#"{"$type": "test.cat.note", "text": "Purr."}"#;
    let full = repository(&[("test.cat.note/1", note), ("test.cat.post/1", POST)]);
    let audience = |view: &RecordView| view.path == "test.cat.note/1";
    let did = full.commit.content().did.as_str().to_owned();
    let selected = full
        .project_selected(&TERMS, audience)
        .expect("a projection");
    let lines = triples(&selected);
    let commit = format!("{}{}", TERMS.base, full.commit.cid());
    let reached: BTreeSet<_> = lines
        .iter()
        .filter(|(s, p, _)| *s == commit && p == TERMS.record)
        .map(|(_, _, o)| o.clone())
        .collect();
    assert_eq!(
        reached,
        BTreeSet::from([format!("{}{did}/test.cat.note/1", TERMS.base)])
    );
    assert!(!lines.iter().any(|(s, _, _)| s.contains("test.cat.post")));

    // A block that the host withholds is refused on reading, not left out of the dataset.
    let [first, _] = steps();
    let withheld = first.read().records().expect("records")[0].record;
    let mut reader = CarReader::new(first.car.as_slice(), LIMITS).expect("a CAR file");
    let mut writer = Writer::new(Vec::new(), reader.roots()).expect("a header");
    for block in reader.by_ref() {
        let (cid, bytes) = block.expect("a block");
        if cid != withheld {
            writer.write(&cid, &bytes).expect("a block");
        }
    }
    let kept = writer.into_inner();
    match Repository::read(kept.as_slice(), LIMITS) {
        Err(RepositoryError::Missing(cid)) => assert_eq!(cid, withheld),
        other => panic!("a withheld block must be refused, not {}", other.is_ok()),
    }
}
