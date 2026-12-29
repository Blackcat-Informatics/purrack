// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The records of a repository as RDF, in synthetic terms.

use std::collections::{BTreeMap, BTreeSet};

use purrack_atproto::{Cid, Codec, Data, Did, Limits as DataLimits, Object};
use purrack_repo::{
    BlockMap, ProjectionError, Repository, RepositoryError, Tree, Vocabulary, write_repository,
};
use purrdf_core::canonical_labelling::{LabellingCapacity, Limit};
use purrdf_gts::v2::snapshot::ProjectionVariant;
use purrdf_gts::v2::{Line, RdfFold, SegmentWriter, Term, TermId};

use super::store::graph;
use super::{LIMITS, blocks_of, car, read_steps, steps, unhex};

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

/// Put a dataset through a GTS file. This gives the dataset that the file holds and its
/// digest, which the order of its lines does not change. The digest compares public
/// content. It authenticates nothing.
fn stored<T>(fold: &RdfFold, read: impl FnOnce(&RdfFold) -> T) -> (T, [u8; 32]) {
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
            // No name repeats the names above it, so a hostile record cannot swell them.
            assert!(purrdf_iri::parse(key.0).is_ok() && key.0.len() < 128);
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
    // Two records have the same content, so they share its node.
    let note = r#"{"$type": "test.cat.note", "text": "Purr."}"#;
    let long = format!(
        r#"{{"$type": "test.cat.note", "{}": [[1], [2]]}}"#,
        "n".repeat(500)
    );
    let repo = repository(&[
        ("test.cat.note/1", note),
        ("test.cat.post/1", POST),
        ("test.unknown.thing/1", note),
        ("test.unknown.thing/2", &long),
    ]);
    let content = repo.commit.content();
    let commit = name(repo.commit.cid());
    let text = |text: &str| Some(Data::String(text.to_owned()));
    stored(&repo.project(&TERMS).expect("a projection"), |fold| {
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
            assert_eq!(reader.value(version), Data::Object((*view.value).clone()));
        }
    });
}

#[test]
fn the_order_of_a_car_file_does_not_change_the_digest() {
    let [first, _] = steps();
    let mut blocks = blocks_of(&first.car);
    blocks.reverse();
    let reversed = Repository::read(car(first.cid, &blocks).as_slice(), LIMITS);
    let digest = |repo: &Repository| stored(&repo.project(&TERMS).expect("a projection"), |_| ()).1;
    assert_eq!(digest(&first.read()), digest(&reversed.expect("a file")));
}

#[test]
fn a_vocabulary_that_loses_a_difference_is_refused() {
    let repo = steps()[0].read();
    let refused = [
        (
            "base",
            Vocabulary {
                base: "https://data.test/x",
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
                base: "https://",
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

const STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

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
fn an_audience_names_only_its_records() {
    let note = r#"{"$type": "test.cat.note", "text": "Purr."}"#;
    let repo = repository(&[("test.cat.note/1", note), ("test.cat.post/1", POST)]);
    let whole = repo.project(&TERMS).expect("a projection");
    let some = repo.project_selected(&TERMS, |view| view.path == "test.cat.note/1");
    let some = some.expect("a projection");
    let (whole_lines, some_lines) = (triples(&whole), triples(&some));

    // Each line of the audience is a line of the whole, the lines of the commit too.
    assert!(some_lines.is_subset(&whole_lines));
    // The records of the signed repository are the measure of what is missing.
    let missing = |lines: &BTreeSet<Triple>| -> Vec<String> {
        let paths = lines.iter().filter(|line| line.1 == TERMS.path);
        let paths: BTreeSet<_> = paths.map(|line| line.2.as_str()).collect();
        let views = repo.records().expect("records").into_iter();
        let views = views.map(|view| view.path);
        views
            .filter(|path| !paths.contains(format!("{path}^^{STRING}").as_str()))
            .collect()
    };
    assert_eq!(missing(&whole_lines), Vec::<String>::new());
    assert_eq!(missing(&some_lines), ["test.cat.post/1"]);
    // Neither the refused record nor its content version is named.
    let refused = repo.records().expect("records").remove(1);
    for hidden in [refused.path, refused.record.to_string()] {
        let names = |line: &Triple| [&line.0, &line.2].iter().any(|text| text.contains(&hidden));
        assert!(whole_lines.iter().any(names));
        assert!(!some_lines.iter().any(names));
    }
    assert_ne!(stored(&whole, |_| ()).1, stored(&some, |_| ()).1);
}

#[test]
fn a_withheld_record_block_is_refused_before_any_audience_sees_it() {
    // The audience projection needs the repository, and the repository needs every record.
    let [first, _] = steps();
    let withheld = first.read().records().expect("records")[0].record;
    let mut blocks = blocks_of(&first.car);
    blocks.retain(|(cid, _)| *cid != withheld);
    match Repository::read(car(first.cid, &blocks).as_slice(), LIMITS) {
        Err(RepositoryError::Missing(cid)) => assert_eq!(cid, withheld),
        other => panic!("a read without a record must fail, not {}", other.is_ok()),
    }
}

#[test]
fn a_stray_percent_sign_in_a_did_gives_valid_names() {
    let [first, _] = steps();
    let read = first.read();
    let mut content = read.commit.content().clone();
    content.did = Did::new("did:web:cat%zz").expect("a DID");
    let commit = content.sign(first.signature).expect("a commit");
    let file = write_repository(&commit, &read.blocks, Vec::new()).expect("a file");
    let repo = Repository::read(file.as_slice(), LIMITS).expect("a repository");
    let fold = repo.project(&TERMS).expect("a projection");
    // The reader checks each name.
    let reader = Reader::new(&fold);
    let mut nodes = reader.lines.keys().map(|(node, _)| *node);
    assert!(nodes.any(|node| node.starts_with("https://data.test/did:web:cat%25zz/")));
}

#[test]
fn the_reference_graph_does_not_change_with_the_car_order() {
    // The graph of the reference account's newest commit, read from its CAR file in two orders.
    let steps = read_steps(include_str!("../fixture/reference.json"));
    let last = steps.last().expect("a commit");
    let digest = |repo: &Repository| stored(&repo.project(&TERMS).expect("a projection"), |_| ()).1;
    let mut blocks = blocks_of(&last.car);
    blocks.reverse();
    let reversed = Repository::read(car(last.cid, &blocks).as_slice(), LIMITS);
    assert_eq!(digest(&last.read()), digest(&reversed.expect("a file")));
}

#[test]
fn facet_offsets_count_the_bytes_of_the_text_in_the_dataset() {
    // The marks follow letters of two and four bytes, so a count of characters would
    // select other text. The last mark ends after the text, and stays as it was written.
    let record = r#"{"$type": "test.cat.post", "text": "señor 🐈 #miau", "facets": [
        {"index": {"byteStart": 0, "byteEnd": 6}}, {"index": {"byteStart": 7, "byteEnd": 11}},
        {"index": {"byteStart": 12, "byteEnd": 17}}, {"index": {"byteStart": 12, "byteEnd": 99}}
    ]}"#;
    let repo = repository(&[("test.cat.post/1", record)]);
    let content = name(&repo.records().expect("records")[0].record);
    let (post, _) = stored(&repo.project(&TERMS).expect("a projection"), |fold| {
        let reader = Reader::new(fold);
        let mut nodes = reader.lines.keys().map(|(node, _)| *node);
        reader.value(nodes.find(|node| *node == content).expect("the post"))
    });
    let Data::Object(post) = post else {
        panic!("not an object")
    };
    let text = post.text("text").expect("the text");
    let Some(Data::Array(facets)) = post.get("facets") else {
        panic!("no facets")
    };
    let marks = facets.iter().map(|facet| {
        let Data::Object(facet) = facet else {
            panic!("no facet")
        };
        let Some(Data::Object(index)) = facet.get("index") else {
            panic!("no index")
        };
        let at = |name| match index.get(name) {
            Some(Data::Integer(at)) => usize::try_from(*at).expect("an offset"),
            _ => panic!("no {name}"),
        };
        text.get(at("byteStart")..at("byteEnd"))
    });
    assert_eq!(
        marks.collect::<Vec<_>>(),
        [Some("señor"), Some("🐈"), Some("#miau"), None]
    );
}

#[test]
fn two_json_spellings_of_one_record_give_one_projection_and_no_source_claim() {
    // The record is stored as DRISL, so its key order and escapes are not kept. The two
    // spellings below are different JSON texts for one native record.
    let plain = r#"{"$type": "test.cat.note", "text": "é"}"#;
    let spelled = "{\"text\": \"\\u00e9\",\n  \"$type\": \"test.cat.note\"}";
    let first = repository(&[("test.cat.note/1", plain)]);
    let second = repository(&[("test.cat.note/1", spelled)]);
    assert_eq!(first.commit.cid(), second.commit.cid());
    let lines = triples(&first.project(&TERMS).expect("a projection"));
    assert_eq!(
        triples(&first.project(&TERMS).expect("a projection")),
        triples(&second.project(&TERMS).expect("a projection"))
    );
    // Nothing in the dataset records the spelling: no escape, and no whitespace of the text.
    assert!(!lines.iter().any(|(s, p, o)| {
        [s, p, o]
            .iter()
            .any(|t| t.contains("\\u00e9") || t.contains('\n'))
    }));
}
