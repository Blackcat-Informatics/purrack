// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The records of a repository as RDF, in synthetic terms.

use std::collections::{BTreeMap, BTreeSet};

use purrack_atproto::{Cid, Codec, Data, Did, Limits as DataLimits, Object, StrongRef, Tid};
use purrack_repo::{
    BlockMap, LabelError, LabelToken, ProjectionError, RecordView, Repository, RepositoryError,
    Tree, Vocabulary, hidden_by_labels, write_repository,
};
use purrdf_core::canonical_labelling::{LabellingCapacity, Limit};
use purrdf_gts::v2::snapshot::ProjectionVariant;
use purrdf_gts::v2::{Line, RdfFold, SegmentWriter, Term, TermId};
use purrdf_lex::json::{Kind, Limits as JsonLimits, occurrences};
use purrdf_lex::json_escape::unescape;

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
fn a_label_that_hides_a_record_leaves_it_out_of_the_visible_projection() {
    let note = r#"{"$type": "test.cat.note", "text": "Purr."}"#;
    let repo = repository(&[("test.cat.note/1", note), ("test.cat.post/1", POST)]);
    let label = LabelToken {
        source: "moderator",
        subject: "test.cat.note/1",
        value: "spam",
        created: 1,
        negated: false,
        expires: Some(10),
    };
    let hidden = repo
        .project_visible(&TERMS, &[label], 5)
        .expect("a projection");
    let audience = repo
        .project_selected(&TERMS, |view| view.path != "test.cat.note/1")
        .expect("a projection");
    assert_eq!(triples(&hidden), triples(&audience));
    // The label expires at 10, so at 10 the record is visible again.
    let expired = repo
        .project_visible(&TERMS, &[label], 10)
        .expect("a projection");
    assert_eq!(
        triples(&expired),
        triples(&repo.project(&TERMS).expect("whole"))
    );
    // Two current tokens that tie give no decision.
    let tie = LabelToken {
        source: "other",
        ..label
    };
    let tied = repo.project_visible(&TERMS, &[label, tie, LabelToken { created: 1, ..tie }], 5);
    assert!(
        matches!(tied, Err(purrack_repo::ProjectionError::Labels(_))),
        "{tied:?}"
    );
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
    // The applicable records of the signed repository, by the audience's own rule, are
    // exactly the records the audience dataset holds, and no other.
    let projected = |lines: &BTreeSet<Triple>| -> BTreeSet<String> {
        let paths = lines.iter().filter(|line| line.1 == TERMS.path);
        paths.map(|line| line.2.clone()).collect()
    };
    let all = repo.records().expect("records");
    let applicable = |keep: fn(&RecordView) -> bool| -> BTreeSet<String> {
        all.iter()
            .filter(|view| keep(view))
            .map(|view| format!("{}^^{STRING}", view.path))
            .collect()
    };
    assert_eq!(projected(&whole_lines), applicable(|_| true));
    let note = |view: &RecordView| view.path == "test.cat.note/1";
    assert_eq!(projected(&some_lines), applicable(note));
    assert_eq!(applicable(note).len(), 1);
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

/// A strong reference keeps its target as text. The target is not a link of the record, so
/// the record's links leave it out. The quote adds the target only as a literal, and no node
/// for it. The record's own version is a different identifier.
#[test]
fn a_quote_keeps_its_target_as_text_apart_from_the_record_version() {
    const QUOTE: &str = "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a";
    let quoting = format!(
        r#"{{"$type": "test.cat.post", "text": "Purr.", "quote": {{"uri": "at://did:web:cat.test/test.cat.post/0", "cid": "{QUOTE}"}}}}"#
    );
    let repo = repository(&[("test.cat.post/1", &quoting)]);
    let view = &repo.records().expect("records")[0];
    // The quote is read as the lexicon's strong reference, so its target is the one that the
    // reader accepts, not a substitute of this test.
    let Some(Data::Object(quote)) = view.value.get("quote") else {
        panic!("a quote object");
    };
    let reference = StrongRef::try_from(quote).expect("a strong reference");
    assert_eq!(reference.cid.to_string(), QUOTE);
    assert!(view.links.is_empty(), "a quote target is text, not a link");
    assert_ne!(view.record.to_string(), QUOTE);
    let lines = triples(&repo.project(&TERMS).expect("a projection"));
    assert!(
        lines
            .iter()
            .any(|line| line.2 == format!("{QUOTE}^^{STRING}")),
        "the target is kept as a literal"
    );
    // A node is named by the base and a CID. The record's own version is such a node, so
    // the same spelling shows that the check below can find one.
    let version = name(&view.record);
    assert!(
        lines.iter().any(|line| line.2 == version),
        "the record's own version is a node"
    );
    let target = format!("{}{QUOTE}", TERMS.base);
    assert!(
        !lines
            .iter()
            .any(|line| line.0 == target || line.2 == target),
        "no node is named by the target"
    );
}

/// A quote names a version of a record that the repository no longer holds. No record has
/// that version, so the quote stays text: its target is a literal, and no node names it. The
/// current version of the quoted record is a different node.
#[test]
fn a_quote_of_a_version_that_is_gone_stays_unresolved() {
    let note = r#"{"$type": "test.cat.note", "text": "Purr."}"#;
    let changed = r#"{"$type": "test.cat.note", "text": "Purr, again."}"#;
    let old = repository(&[("test.cat.note/1", note)]);
    let old_cid = old.records().expect("records")[0].record;
    let quoting = format!(
        r#"{{"$type": "test.cat.post", "text": "Purr.", "quote": {{"uri": "at://did:web:cat.test/test.cat.note/1", "cid": "{old_cid}"}}}}"#
    );
    let now = repository(&[("test.cat.note/1", changed), ("test.cat.post/1", &quoting)]);
    let views = now.records().expect("records");
    assert!(
        views.iter().all(|view| view.record != old_cid),
        "no current record has the quoted version"
    );
    let post = views
        .iter()
        .find(|view| view.path == "test.cat.post/1")
        .expect("the quoting post");
    let Some(Data::Object(quote)) = post.value.get("quote") else {
        panic!("a quote object");
    };
    let reference = StrongRef::try_from(quote).expect("a strong reference");
    assert_eq!(reference.cid, old_cid);
    let lines = triples(&now.project(&TERMS).expect("a projection"));
    assert!(
        lines
            .iter()
            .any(|line| line.2 == format!("{old_cid}^^{STRING}")),
        "the gone version is kept as a literal"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.0 == name(&old_cid) || line.2 == name(&old_cid)),
        "no node names the gone version"
    );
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
    let predicates = [
        TERMS.account,
        TERMS.revision,
        TERMS.tree_root,
        TERMS.record,
        TERMS.uri,
        TERMS.path,
        TERMS.content,
        TERMS.member,
        TERMS.name,
        TERMS.index,
        TERMS.value,
        TERMS.link,
        TERMS.kind,
    ];
    // Every line is one of the vocabulary's predicates, so the dataset has no field for a token or an ordinal of the source.
    assert!(
        lines
            .iter()
            .all(|(_, p, _)| predicates.contains(&p.as_str()))
    );
    // Nothing in the dataset records the spelling: no escape, and no whitespace of the text.
    assert!(!lines.iter().any(|(s, p, o)| {
        [s, p, o]
            .iter()
            .any(|t| t.contains("\\u00e9") || t.contains('\n'))
    }));
}

/// A JSON text that was kept beside the content version it was read into. The digest
/// covers its bytes, because two texts of one record cannot be told apart by content.
struct Retained<'a> {
    content: Cid,
    octets: Cid,
    text: &'a str,
}

impl<'a> Retained<'a> {
    fn new(content: Cid, text: &'a str) -> Self {
        let octets = Cid::of(Codec::Raw, text.as_bytes());
        Self {
            content,
            octets,
            text,
        }
    }
}

/// Why a kept text is not the source of a content version.
#[derive(Debug, PartialEq, Eq)]
enum Mismatch {
    Octets,
    Version,
    Json,
    Value(String),
}

/// The place of each value among its siblings, and its token as written. The key is the
/// path of the value. A container has no token here: its members are compared one by one.
type Source = BTreeMap<String, (usize, Option<String>)>;

/// Compare a kept text with the value that a dataset holds for `version`. This reads the
/// text itself and does not use the crate's own JSON reader. It refuses some texts that
/// the reader accepts, and never accepts a text that differs: a number spelled `9.0` or
/// `9e0` is refused as not `9`, a `$link` or `$bytes` object is refused as a record, and a
/// name that holds `/` is refused when its path equals that of a nested value.
fn compare(kept: &Retained<'_>, version: &Cid, native: &Data) -> Result<Source, Mismatch> {
    let text = kept.text;
    if Cid::of(Codec::Raw, text.as_bytes()) != kept.octets {
        return Err(Mismatch::Octets);
    }
    if kept.content != *version {
        return Err(Mismatch::Version);
    }
    let mut nodes: Vec<(String, &Data)> = Vec::new();
    let mut source = Source::new();
    let Ok(all) = occurrences(text, JsonLimits::DEFAULT) else {
        return Err(Mismatch::Json);
    };
    let written = |span| text.get(span).ok_or(Mismatch::Json);
    for found in all {
        let (path, value) = match found.parent.map(|parent| &nodes[parent]) {
            None => (String::new(), Some(native)),
            Some((path, Data::Object(object))) => {
                let Some(Ok(name)) = found.key.map(written).transpose()?.map(unescape) else {
                    return Err(Mismatch::Json);
                };
                (format!("{path}/{name}"), object.get(&name))
            }
            Some((path, Data::Array(items))) => (
                format!("{path}/{}", found.ordinal),
                items.get(found.ordinal),
            ),
            Some((path, _)) => panic!("a scalar with members: {path}"),
        };
        let token = written(found.span)?;
        let same = match (found.kind, value) {
            (Kind::Object, Some(Data::Object(object))) => object.entries().len() == found.size,
            (Kind::Array, Some(Data::Array(items))) => items.len() == found.size,
            (Kind::String, Some(Data::String(native))) => {
                unescape(token).is_ok_and(|text| text == native.as_str())
            }
            (Kind::Number, Some(Data::Integer(native))) => token.parse() == Ok(*native),
            (Kind::True, Some(Data::Bool(native))) => *native,
            (Kind::False, Some(Data::Bool(native))) => !native,
            (Kind::Null, Some(Data::Null)) => true,
            _ => false,
        };
        let token = match found.kind {
            Kind::Object | Kind::Array => None,
            Kind::String => Some(format!("\"{token}\"")),
            _ => Some(token.to_owned()),
        };
        // A repeated name would hide a missing one from the count of members.
        let again = source
            .insert(path.clone(), (found.ordinal, token))
            .is_some();
        match value {
            Some(value) if same && !again => nodes.push((path, value)),
            _ => return Err(Mismatch::Value(path)),
        }
    }
    Ok(source)
}

#[test]
fn a_kept_json_text_gives_the_tokens_and_places_that_the_dataset_lacks() {
    let first =
        r#"{"$type": "test.cat.note", "text": "caf\u00e9 #x", "langs": ["fr", "fr"], "lives": 9}"#;
    let second = r#"{"lives":9,"langs":["fr","\u0066r"],"text":"café #x","$type":"test.cat.note"}"#;
    let changed = first.replace("#x", "#y");
    let recounted = first.replace(": 9", ": 8");
    let repeated = first.replace(r#""lives": 9"#, r#""text": "café #x""#);
    let dropped = first.replace(r#", "lives": 9"#, "");
    let repo = repository(&[
        ("test.cat.note/1", first),
        (
            "test.cat.note/2",
            r#"{"$type": "test.cat.note", "text": "Purr.", "langs": ["fr", "fr"], "lives": 9}"#,
        ),
    ]);
    let views = repo.records().expect("records");
    let [version, other] = [&views[0].record, &views[1].record];
    stored(&repo.project(&TERMS).expect("a projection"), |fold| {
        let reader = Reader::new(fold);
        let value = |cid: &Cid| {
            let node = name(cid);
            let node = reader.lines.keys().find(|(subject, _)| *subject == node);
            reader.value(node.expect("a version").0)
        };
        let native = value(version);
        let read = |text| compare(&Retained::new(*version, text), version, &native);

        // Both texts hold the record, and only the text says how it was written.
        let [one, two] = [first, second].map(|text| read(text).expect("a source"));
        let at = |place, token: &str| (place, Some(token.to_owned()));
        assert_eq!(one["/text"], at(1, r#""caf\u00e9 #x""#));
        assert_eq!(two["/text"], at(2, r#""café #x""#));
        assert_eq!(one["/langs/1"], at(1, r#""fr""#));
        assert_eq!(two["/langs/1"], at(1, r#""\u0066r""#));
        assert_eq!((one["/langs"].0, two["/langs"].0), (2, 1));
        assert!(one.keys().eq(two.keys()));

        let value_at = |path: &str| Err(Mismatch::Value(path.to_owned()));
        assert_eq!(read(first.trim_end_matches('}')), Err(Mismatch::Json));
        assert_eq!(read(&changed), value_at("/text"));
        assert_eq!(read(&recounted), value_at("/lives"));
        assert_eq!(read(&repeated), value_at("/text"));
        assert_eq!(read(&dropped), value_at(""));
        // The text of one record is not the source of another, whatever it was kept with.
        let kept = Retained::new(*version, first);
        assert_eq!(compare(&kept, other, &value(other)), Err(Mismatch::Version));
        let kept = Retained::new(*other, first);
        assert_eq!(compare(&kept, other, &value(other)), value_at("/text"));
        // An equal record in another spelling is not the text that was kept.
        let mut kept = Retained::new(*version, first);
        kept.text = second;
        assert_eq!(compare(&kept, version, &native), Err(Mismatch::Octets));
    });
}

/// A host decision about one record, from one source: `true` for a label that hides it,
/// `false` for its withdrawal. Each source's last decision on a record stands, and the
/// record is hidden while any source still hides it, so withdrawing one label does not
/// show a record that another source hides.
type Label<'a> = (&'a str, &'a str, bool);

fn admitted(labels: &[Label<'_>], path: &str) -> bool {
    let mut latest = BTreeMap::new();
    for (label, source, hidden) in labels {
        if *label == path {
            latest.insert(*source, *hidden);
        }
    }
    !latest.values().any(|hidden| *hidden)
}

/// The lines of a record that the dataset reaches from its own node.
fn reachable(lines: &BTreeSet<Triple>, root: &str) -> BTreeSet<Triple> {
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
fn clean(repo: &Repository, labels: &[Label<'_>]) -> BTreeSet<Triple> {
    let fold = repo
        .project_selected(&TERMS, |view| admitted(labels, &view.path))
        .expect("a projection");
    triples(&fold)
}

/// The state of an incremental reader: the last revision it applied in full, the commit
/// lines and each record's own lines. A record keeps its lines while its content version
/// stays the same, so only a changed record is projected again.
#[derive(Default)]
struct Mirror {
    /// The index of the last revision applied in full, or `None` before the first one.
    applied: Option<usize>,
    /// How many record projections the reader has run, so a test can see what it reuses.
    projected: usize,
    commit: String,
    head: BTreeSet<Triple>,
    /// For each path: its content version, its node and its own lines.
    records: BTreeMap<String, (Cid, String, BTreeSet<Triple>)>,
}

impl Mirror {
    /// Apply revision `index`, or refuse it. A refused revision changes nothing.
    fn advance(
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
    fn view(&self, labels: &[Label<'_>], hidden: &BTreeSet<&str>) -> Option<BTreeSet<Triple>> {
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
    fn shown(&self, labels: &[Label<'_>]) -> BTreeSet<Triple> {
        self.view(labels, &BTreeSet::new())
            .expect("an applied revision")
    }

    /// How many revisions the head, at index `head`, is ahead of the one applied. Before
    /// any revision is applied, every revision up to the head is pending.
    fn lag(&self, head: usize) -> usize {
        self.applied.map_or(head + 1, |applied| head - applied)
    }
}

/// The same records as `repo`, signed at another revision, so that each revision of a test
/// has its own identifier.
fn at_revision(repo: &Repository, micros: u64) -> Repository {
    let [first, _] = steps();
    let mut content = repo.commit.content().clone();
    content.rev = Tid::new(micros, 0).expect("a revision");
    let commit = content.sign(first.signature).expect("a commit");
    let file = write_repository(&commit, &repo.blocks, Vec::new()).expect("a file");
    Repository::read(file.as_slice(), LIMITS).expect("a repository")
}

/// The same repository without one block. `Repository::read` never gives such a value.
fn without(repo: &Repository, cid: Cid) -> Repository {
    let mut blocks = BlockMap::default();
    for (kept, bytes) in repo.blocks.iter() {
        if *kept != cid {
            blocks.insert(kept.codec(), bytes.to_vec());
        }
    }
    let mut cut = repo.clone();
    cut.blocks = blocks;
    cut
}

/// Three revisions of one account: a first, a change to one record, and a deletion.
fn three_revisions() -> [Repository; 3] {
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

/// A reader that applies revisions in turn agrees with a clean rebuild after each one, and
/// projects only what changed. It refuses a withheld revision, and it shows no view before
/// its first revision.
#[test]
fn an_incremental_update_matches_a_clean_rebuild() {
    let revisions = three_revisions();
    // The records that each revision projects: all three, then only the changed one, then
    // none, because the deletion projects nothing.
    let projected = [3, 1, 0];
    let mut mirror = Mirror::default();
    let mut seen = 0;
    for (index, repo) in revisions.iter().enumerate() {
        mirror.advance(index, Ok(repo.clone())).expect("an update");
        assert_eq!(
            mirror.projected - seen,
            projected[index],
            "revision {index}"
        );
        seen = mirror.projected;
        assert_eq!(mirror.shown(&[]), clean(repo, &[]), "revision {index}");
    }
    let gone = format!("{}^^{STRING}", "test.cat.note/2");
    assert!(
        !mirror
            .shown(&[])
            .iter()
            .any(|line| line.1 == TERMS.path && line.2 == gone)
    );

    // A withheld block refuses the next revision with the record it names, and the reader
    // keeps the last revision it applied in full.
    let [_, second] = steps();
    let withheld_cid = second.read().records().expect("records")[0].record;
    let withheld = || {
        let mut blocks = blocks_of(&second.car);
        blocks.retain(|(cid, _)| *cid != withheld_cid);
        Repository::read(car(second.cid, &blocks).as_slice(), LIMITS)
    };
    let read = withheld();
    assert!(matches!(&read, Err(RepositoryError::Missing(cid)) if *cid == withheld_cid));
    let before = mirror.shown(&[]);
    assert!(mirror.advance(3, read).is_err());
    assert_eq!(mirror.applied, Some(2));
    assert_eq!(mirror.shown(&[]), before);
    assert_eq!(mirror.lag(3), 1);

    // A revision that was read, and then lost the withheld block, fails inside the reader,
    // because the head projection reads every record. The reader keeps its state.
    let cut = without(&second.read(), withheld_cid);
    let error = mirror.advance(3, Ok(cut)).expect_err("a refused update");
    assert!(
        error.contains(&format!("Missing({withheld_cid:?})")),
        "{error}"
    );
    assert_eq!(mirror.applied, Some(2));
    assert_eq!(mirror.shown(&[]), before);

    // Before any revision is applied there is no view, and every revision is pending.
    let mut fresh = Mirror::default();
    assert!(fresh.advance(0, withheld()).is_err());
    assert!(
        fresh
            .advance(0, Ok(without(&second.read(), withheld_cid)))
            .is_err()
    );
    assert_eq!(fresh.view(&[], &BTreeSet::new()), None);
    assert_eq!(fresh.lag(0), 1);
}

/// Host decisions hide a record at once at a fixed revision, and a record stays hidden
/// while any source still hides it. Withdrawing one label leaves the others in force.
#[test]
fn a_label_hides_a_record_until_every_source_withdraws() {
    let revisions = three_revisions();
    let mut mirror = Mirror::default();
    for (index, repo) in revisions.iter().enumerate() {
        mirror.advance(index, Ok(repo.clone())).expect("an update");
    }
    let shown = format!("{}^^{STRING}", "test.cat.note/1");
    let post = format!("{}^^{STRING}", "test.cat.post/1");
    let has =
        |view: &BTreeSet<Triple>, line: &str| view.iter().any(|t| t.1 == TERMS.path && t.2 == line);
    let hidden = [("test.cat.note/1", "host", true)];
    let view = mirror.shown(&hidden);
    assert_eq!(view, clean(&revisions[2], &hidden));
    assert!(!has(&view, &shown));
    assert!(has(&view, &post));
    let withdrawn = [
        ("test.cat.note/1", "host", true),
        ("test.cat.note/1", "host", false),
    ];
    assert_eq!(mirror.shown(&withdrawn), clean(&revisions[2], &withdrawn));
    assert!(has(&mirror.shown(&withdrawn), &shown));

    let both = [
        ("test.cat.note/1", "moderation", true),
        ("test.cat.note/1", "policy", true),
        ("test.cat.note/1", "moderation", false),
    ];
    let still = mirror.shown(&both);
    assert_eq!(still, clean(&revisions[2], &both));
    assert!(!has(&still, &shown));
    let all_withdrawn = [
        both[0],
        both[1],
        both[2],
        ("test.cat.note/1", "policy", false),
    ];
    assert_eq!(
        mirror.shown(&all_withdrawn),
        clean(&revisions[2], &all_withdrawn)
    );
    assert!(has(&mirror.shown(&all_withdrawn), &shown));
}

/// The dataset that the crate's label decision and the host's local decisions admit for
/// one clean revision. A record is shown when no host decision and no label hides it.
fn audience_clean(
    repo: &Repository,
    local: &[Label<'_>],
    hidden: &BTreeSet<&str>,
) -> BTreeSet<Triple> {
    let fold = repo
        .project_selected(&TERMS, |view| {
            admitted(local, &view.path) && !hidden.contains(view.path.as_str())
        })
        .expect("a projection");
    triples(&fold)
}

/// A label that is later negated is retracted at each revision, whatever order its tokens
/// arrive in, and an earlier-created negation does not retract it.
#[test]
fn a_later_negation_retracts_its_label_at_each_revision() {
    let revisions = three_revisions();
    let mut mirror = Mirror::default();
    let label = LabelToken {
        source: "moderation",
        subject: "test.cat.note/1",
        value: "spam",
        created: 1,
        negated: false,
        expires: None,
    };
    let retraction = LabelToken {
        negated: true,
        created: 2,
        ..label
    };
    for (index, repo) in revisions.iter().enumerate() {
        mirror.advance(index, Ok(repo.clone())).expect("an update");
        let forward = hidden_by_labels(&[label, retraction], 5).expect("a decision");
        let reverse = hidden_by_labels(&[retraction, label], 5).expect("a decision");
        assert!(forward.is_empty(), "a later negation hides nothing");
        assert_eq!(forward, reverse, "arrival order does not matter");
        assert_eq!(
            mirror.view(&[], &forward).expect("applied"),
            audience_clean(repo, &[], &forward)
        );
    }
    let stale = LabelToken {
        created: 0,
        ..retraction
    };
    let kept = hidden_by_labels(&[label, stale], 5).expect("a decision");
    assert_eq!(kept, BTreeSet::from(["test.cat.note/1"]));
}

/// A label hides its record before its expiry and not from it, at each revision. The expired
/// token stays in the history, and the local hide of the host still holds.
#[test]
fn an_expired_label_stops_hiding_at_the_observation_time() {
    let revisions = three_revisions();
    let mut mirror = Mirror::default();
    let history = [LabelToken {
        source: "moderation",
        subject: "test.cat.note/1",
        value: "spam",
        created: 1,
        negated: false,
        expires: Some(10),
    }];
    let local = [("test.cat.note/1", "host", true)];
    let shown = format!("{}^^{STRING}", "test.cat.note/1");
    let has =
        |view: &BTreeSet<Triple>, line: &str| view.iter().any(|t| t.1 == TERMS.path && t.2 == line);
    for (index, repo) in revisions.iter().enumerate() {
        mirror.advance(index, Ok(repo.clone())).expect("an update");
        let before = hidden_by_labels(&history, 9).expect("a decision");
        assert!(!has(&mirror.view(&[], &before).expect("applied"), &shown));
        assert_eq!(
            mirror.view(&[], &before).expect("applied"),
            audience_clean(repo, &[], &before)
        );
        let at = hidden_by_labels(&history, 10).expect("a decision");
        assert!(
            at.is_empty(),
            "an expiry at the observation time is expired"
        );
        assert_eq!(
            mirror.view(&[], &at).expect("applied"),
            audience_clean(repo, &[], &at)
        );
        // The host hides the record locally, and an expired label does not undo that.
        let kept = mirror.view(&local, &at).expect("applied");
        assert!(!has(&kept, &shown));
        assert_eq!(kept, audience_clean(repo, &local, &at));
    }
    assert_eq!(history.len(), 1, "the expired token stays in the history");
}

/// Two tokens with the latest creation time give no decision, whatever their order. A tie among
/// older tokens does not block a newest token that is unique, and that token decides.
#[test]
fn a_tie_among_older_tokens_does_not_block_the_newest() {
    let first = LabelToken {
        source: "moderation",
        subject: "test.cat.note/1",
        value: "spam",
        created: 3,
        negated: false,
        expires: None,
    };
    let second = LabelToken {
        negated: true,
        ..first
    };
    assert_eq!(hidden_by_labels(&[first, second], 5), Err(LabelError::Tie));
    assert_eq!(hidden_by_labels(&[second, first], 5), Err(LabelError::Tie));
    let newest = LabelToken {
        created: 5,
        ..first
    };
    let order = [first, newest, second];
    // The newest token is not negated, so it hides the record whatever the older ones say.
    let hidden = BTreeSet::from(["test.cat.note/1"]);
    assert_eq!(hidden_by_labels(&order, 9), Ok(hidden.clone()));
    let reversed = [second, newest, first];
    assert_eq!(hidden_by_labels(&reversed, 9), Ok(hidden));
}

/// The bytes of each revision, as a host would persist them, are read again, each by a
/// reader with no earlier state. Each agrees with a clean rebuild. The reopen stays in one
/// process: no shipped program reads these files.
#[test]
fn a_fresh_reader_reopens_the_persisted_bytes() {
    let revisions = three_revisions();
    let persisted: Vec<Vec<u8>> = revisions
        .iter()
        .map(|repo| write_repository(&repo.commit, &repo.blocks, Vec::new()).expect("a file"))
        .collect();
    for (index, bytes) in persisted.iter().enumerate() {
        let mut fresh = Mirror::default();
        let read = Repository::read(bytes.as_slice(), LIMITS);
        fresh.advance(index, read).expect("a reopened revision");
        assert_eq!(
            fresh.shown(&[]),
            clean(&revisions[index], &[]),
            "revision {index}"
        );
    }
}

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

/// The writer of the external qualification. The shell runs it with
/// `PURRACK_QUALIFY_DIR` set to an empty directory, before the reader runs as a separate
/// process. It writes the last revision, a smaller repository that lacks one applicable
/// record, and the last revision without the block of one record. For the reader to check,
/// it also writes the digest and paths, the identifier of the withheld block, and the lines
/// that a reader holds after it applied the three revisions in turn, for no decisions and
/// for each case.
#[test]
#[ignore = "needs PURRACK_QUALIFY_DIR; the clean-process writer"]
fn qualification_writer() {
    let dir = std::path::PathBuf::from(std::env::var_os("PURRACK_QUALIFY_DIR").expect("a dir"));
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
    let mut mirror = Mirror::default();
    for (index, repo) in revisions.iter().enumerate() {
        mirror.advance(index, Ok(repo.clone())).expect("an update");
    }
    let lines = spelled(&mirror.shown(&[]));
    std::fs::write(dir.join("incremental.txt"), lines).expect("a write");
    for case in &CASES {
        let lines = spelled(&mirror.shown(case.labels));
        std::fs::write(dir.join(format!("{}.txt", case.name)), lines).expect("a write");
    }
    let withheld = last.records().expect("records")[0].record;
    let whole = write_repository(&last.commit, &last.blocks, Vec::new()).expect("a file");
    let mut blocks = blocks_of(&whole);
    blocks.retain(|(cid, _)| *cid != withheld);
    let file = car(*last.commit.cid(), &blocks);
    std::fs::write(dir.join("withheld.car"), file).expect("a write");
    std::fs::write(dir.join("withheld.txt"), format!("{withheld:?}")).expect("a write");
}

/// The reader of the external qualification. The shell runs it as its own process, with
/// `PURRACK_QUALIFY_DIR` and `PURRACK_QUALIFY_FILE` naming the writer's output. Only the
/// files of that directory cross from the writer. The rebuild is the reader's own, and the
/// expected paths, digest, lines and identifier are the writer's.
#[test]
#[ignore = "needs PURRACK_QUALIFY_DIR and PURRACK_QUALIFY_FILE; the clean-process reader"]
fn qualification_reader() {
    let dir = std::path::PathBuf::from(std::env::var_os("PURRACK_QUALIFY_DIR").expect("a dir"));
    let name = std::env::var("PURRACK_QUALIFY_FILE").expect("a file");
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
    qualify_decisions(&repo, &dir);
    qualify_withheld(&dir);
}

/// Each case gives the visible paths that it states, and the writer's incremental lines.
fn qualify_decisions(repo: &Repository, dir: &std::path::Path) {
    for case in &CASES {
        let view = clean(repo, case.labels);
        let visible: Vec<&str> = view
            .iter()
            .filter(|line| line.1 == TERMS.path)
            .map(|line| line.2.trim_end_matches(&format!("^^{STRING}")))
            .collect();
        assert_eq!(visible, case.visible, "{}", case.name);
        let file = dir.join(format!("{}.txt", case.name));
        let incremental = std::fs::read_to_string(file).expect("a read");
        assert_eq!(spelled(&view), incremental, "{}", case.name);
    }
}

/// A file that lacks the block of one record is refused, and the refusal names that block.
fn qualify_withheld(dir: &std::path::Path) {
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
