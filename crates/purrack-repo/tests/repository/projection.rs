// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The records of a repository as RDF, in synthetic terms.

use std::collections::{BTreeMap, BTreeSet};

use purrack_atproto::{Cid, Codec, Data, Did, Object, StrongRef};
use purrack_repo::{
    Behind, BlockMap, Follower, LabelError, LabelToken, Outcome, ProjectionError, RecordView,
    Repository, RepositoryError, Vocabulary, hidden_by_labels, write_repository,
};
use purrdf_gts::v2::{Line, RdfFold, Term, TermId};
use purrdf_lex::json::{Kind, Limits as JsonLimits, occurrences};
use purrdf_lex::json_escape::unescape;

use super::host::{
    POST, STRING, TERMS, Triple, admitted, clean, followed, name, repository, shown, slice_between,
    stored, three_revisions, triples,
};
use super::{LIMITS, blocks_of, car, steps, unhex};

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
    // A negation by another source, or of another value, leaves the label in force.
    let other_source = LabelToken {
        source: "other",
        negated: true,
        created: 2,
        ..label
    };
    let other_value = LabelToken {
        source: "moderator",
        value: "nsfw",
        ..other_source
    };
    let kept = repo
        .project_visible(&TERMS, &[label, other_source, other_value], 5)
        .expect("a projection");
    assert_eq!(triples(&kept), triples(&audience));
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

/// Every path of a snapshot and every path that a caller expects has one outcome, and the
/// dataset of the caller holds exactly the records that are projected or stale. Each outcome
/// that a caller must account for occurs here: a withdrawn, withheld, stale and unfamiliar
/// record, and an expected path that the snapshot omits.
#[test]
fn every_record_and_expected_path_has_one_outcome() {
    let note = r#"{"$type": "test.cat.note", "text": "Purr."}"#;
    let unfamiliar = r#"{"$type": "test.own.thing", "text": "Other."}"#;
    let repo = repository(&[
        ("test.cat.note/1", note),
        ("test.cat.note/2", note),
        ("test.cat.note/3", note),
        ("test.cat.post/1", POST),
        ("test.own.thing/1", unfamiliar),
    ]);
    let views = repo.records().expect("records");
    let version = |path: &str| {
        let view = views
            .iter()
            .find(|view| view.path == path)
            .expect("a record");
        view.record
    };
    // The caller holds the current version of note/1, a version of another record for note/2
    // and a path that the snapshot does not hold.
    let expected = BTreeMap::from([
        ("test.cat.note/1".to_owned(), version("test.cat.note/1")),
        ("test.cat.note/2".to_owned(), version("test.cat.post/1")),
        ("test.cat.note/9".to_owned(), version("test.cat.note/1")),
    ]);
    let label = LabelToken {
        source: "moderator",
        subject: "test.cat.post/1",
        value: "spam",
        created: 1,
        negated: false,
        expires: None,
    };
    let known = ["test.cat.note", "test.cat.post"];
    let coverage = repo
        .coverage(
            &known,
            &[label],
            5,
            |view| view.path != "test.cat.note/3",
            &expected,
        )
        .expect("a coverage");
    let got: Vec<(&str, Outcome)> = coverage
        .outcomes()
        .iter()
        .map(|(path, outcome)| (path.as_str(), *outcome))
        .collect();
    assert_eq!(
        got,
        [
            ("test.cat.note/1", Outcome::Projected),
            ("test.cat.note/2", Outcome::Stale),
            ("test.cat.note/3", Outcome::Withheld),
            ("test.cat.note/9", Outcome::Omitted),
            ("test.cat.post/1", Outcome::Withdrawn),
            ("test.own.thing/1", Outcome::Unfamiliar),
        ]
    );
    // The caller's dataset takes the same decisions as the coverage: the collections it maps,
    // the labels that hide and the audience that refuses. Its record paths are the projected
    // and stale ones.
    let hidden = hidden_by_labels(&[label], 5).expect("labels");
    let admitted = |view: &RecordView| {
        view.path
            .split_once('/')
            .is_some_and(|(collection, _)| known.contains(&collection))
            && !hidden.contains(view.path.as_str())
            && view.path != "test.cat.note/3"
    };
    let paths = |fold: &RdfFold| -> BTreeSet<String> {
        triples(fold)
            .into_iter()
            .filter(|line| line.1 == TERMS.path)
            .map(|line| line.2)
            .collect()
    };
    let counted: BTreeSet<String> = coverage
        .outcomes()
        .iter()
        .filter(|(_, outcome)| matches!(outcome, Outcome::Projected | Outcome::Stale))
        .map(|(path, _)| format!("{path}^^{STRING}"))
        .collect();
    let dataset = repo
        .project_selected(&TERMS, admitted)
        .expect("a projection");
    assert_eq!(paths(&dataset), counted);
    // A dataset that omits one applicable record disagrees with the coverage by that record.
    let short = repo
        .project_selected(&TERMS, |view| {
            admitted(view) && view.path != "test.cat.note/1"
        })
        .expect("a projection");
    let missing: Vec<String> = counted.difference(&paths(&short)).cloned().collect();
    assert_eq!(missing, [format!("test.cat.note/1^^{STRING}")]);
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

/// A request for the current revision is refused while the follower is behind, and it is
/// answered once the slice of that revision is applied. Until then no dataset is given.
#[test]
fn a_request_for_a_later_revision_waits_until_its_slice_is_applied() {
    let revisions = three_revisions();
    let required = revisions[2].commit.content().rev;
    let mut follower = Follower::new(&revisions[0]).expect("a start");
    let behind = |follower: &Follower| follower.at_least(required).map(|_| ());
    assert_eq!(
        behind(&follower),
        Err(Behind {
            applied: revisions[0].commit.content().rev,
            required
        })
    );
    for pair in revisions.windows(2).take(1) {
        let (slice, changes) = slice_between(&pair[0], &pair[1]);
        follower
            .apply(slice.as_slice(), LIMITS, &changes, |_| Ok(()))
            .expect("an update");
    }
    assert!(matches!(behind(&follower), Err(Behind { required: r, .. }) if r == required));
    let (slice, changes) = slice_between(&revisions[1], &revisions[2]);
    follower
        .apply(slice.as_slice(), LIMITS, &changes, |_| Ok(()))
        .expect("an update");
    // The ordinary caller: the request now gives the dataset at its revision.
    let labels = [("test.cat.note/1", "host", true)];
    let current = follower.at_least(required).expect("current");
    let fold = current.project_selected(&TERMS, |view| admitted(&labels, &view.path));
    assert_eq!(
        triples(&fold.expect("a projection")),
        clean(&revisions[2], &labels)
    );
}

/// A repository that lost a record's block after it was read gives no partial records.
#[test]
fn a_block_lost_after_the_read_gives_no_records() {
    let mut repo = steps()[0].read();
    let lost = repo.records().expect("records")[0].record;
    let mut blocks = BlockMap::default();
    for (cid, bytes) in repo.blocks.iter().filter(|(cid, _)| **cid != lost) {
        blocks.insert(cid.codec(), bytes.to_vec());
    }
    repo.blocks = blocks;
    let missing = |error| matches!(error, RepositoryError::Missing(cid) if cid == lost);
    assert!(repo.records().is_err_and(missing));
    assert!(Follower::new(&repo).is_err_and(missing));
}

/// A follower that applies slices in turn agrees with a clean rebuild after each one, across
/// a change and a deletion.
#[test]
fn an_incremental_update_matches_a_clean_rebuild() {
    let revisions = three_revisions();
    for (follower, repo) in followed(&revisions).iter().zip(&revisions) {
        assert_eq!(follower.commit(), &repo.commit);
        assert!(follower.records().eq(repo.records().expect("records")));
        assert_eq!(shown(follower, &[]), clean(repo, &[]));
    }
}

/// Host decisions hide a record at once at a fixed revision, and a record stays hidden
/// while any source still hides it. Withdrawing one label leaves the others in force.
#[test]
fn a_label_hides_a_record_until_every_source_withdraws() {
    let revisions = three_revisions();
    let states = followed(&revisions);
    let last = states.last().expect("a state");
    let note = format!("{}^^{STRING}", "test.cat.note/1");
    let post = format!("{}^^{STRING}", "test.cat.post/1");
    let has =
        |view: &BTreeSet<Triple>, line: &str| view.iter().any(|t| t.1 == TERMS.path && t.2 == line);
    let hidden = [("test.cat.note/1", "host", true)];
    let view = shown(last, &hidden);
    assert_eq!(view, clean(&revisions[2], &hidden));
    assert!(!has(&view, &note));
    assert!(has(&view, &post));
    let withdrawn = [
        ("test.cat.note/1", "host", true),
        ("test.cat.note/1", "host", false),
    ];
    assert_eq!(shown(last, &withdrawn), clean(&revisions[2], &withdrawn));
    assert!(has(&shown(last, &withdrawn), &note));

    let both = [
        ("test.cat.note/1", "moderation", true),
        ("test.cat.note/1", "policy", true),
        ("test.cat.note/1", "moderation", false),
    ];
    let still = shown(last, &both);
    assert_eq!(still, clean(&revisions[2], &both));
    assert!(!has(&still, &note));
    let all_withdrawn = [
        both[0],
        both[1],
        both[2],
        ("test.cat.note/1", "policy", false),
    ];
    assert_eq!(
        shown(last, &all_withdrawn),
        clean(&revisions[2], &all_withdrawn)
    );
    assert!(has(&shown(last, &all_withdrawn), &note));
}

/// The dataset that these labels leave visible at an observation time, from the follower. It
/// is the one that a clean rebuild gives.
fn visible(
    follower: &Follower,
    repo: &Repository,
    labels: &[LabelToken<'_>],
    observed: i64,
) -> BTreeSet<Triple> {
    let held = follower.project_visible(&TERMS, labels, observed);
    let held = triples(&held.expect("a projection"));
    let rebuilt = repo.project_visible(&TERMS, labels, observed);
    assert_eq!(held, triples(&rebuilt.expect("a projection")));
    held
}

/// A label that is later negated is retracted at each revision, whatever order its tokens
/// arrive in, and an earlier-created negation does not retract it.
#[test]
fn a_later_negation_retracts_its_label_at_each_revision() {
    let revisions = three_revisions();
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
    for (follower, repo) in followed(&revisions).iter().zip(&revisions) {
        let forward = hidden_by_labels(&[label, retraction], 5).expect("a decision");
        let reverse = hidden_by_labels(&[retraction, label], 5).expect("a decision");
        assert!(forward.is_empty(), "a later negation hides nothing");
        assert_eq!(forward, reverse, "arrival order does not matter");
        // At 1 the retraction is not known yet, so the label still hides the record.
        let hidden = [("test.cat.note/1", "host", true)];
        assert_eq!(
            visible(follower, repo, &[retraction, label], 1),
            clean(repo, &hidden)
        );
        assert_eq!(
            visible(follower, repo, &[retraction, label], 2),
            clean(repo, &[])
        );
    }
    let stale = LabelToken {
        created: 0,
        ..retraction
    };
    let kept = hidden_by_labels(&[label, stale], 5).expect("a decision");
    assert_eq!(kept, BTreeSet::from(["test.cat.note/1"]));
}

/// A label hides its record before its expiry and not from it, at each revision, and the
/// follower and a clean rebuild agree.
#[test]
fn an_expired_label_stops_hiding_at_the_observation_time() {
    let revisions = three_revisions();
    let label = LabelToken {
        source: "moderation",
        subject: "test.cat.note/1",
        value: "spam",
        created: 1,
        negated: false,
        expires: Some(10),
    };
    let hidden = [("test.cat.note/1", "host", true)];
    for (follower, repo) in followed(&revisions).iter().zip(&revisions) {
        assert_eq!(visible(follower, repo, &[label], 9), clean(repo, &hidden));
        assert_eq!(visible(follower, repo, &[label], 10), clean(repo, &[]));
    }
}

/// A token created after the observation time is not yet known, so it neither retracts an
/// earlier hide nor hides a record, and it does not tie with a token that is known.
#[test]
fn a_token_made_after_the_observation_does_not_yet_count() {
    let hide = LabelToken {
        source: "moderation",
        subject: "test.cat.note/1",
        value: "spam",
        created: 1,
        negated: false,
        expires: None,
    };
    let retraction = LabelToken {
        negated: true,
        created: 10,
        ..hide
    };
    let hidden = BTreeSet::from(["test.cat.note/1"]);
    for order in [[hide, retraction], [retraction, hide]] {
        // Before the retraction the hide stands, and at it the retraction is known.
        assert_eq!(hidden_by_labels(&order, 5), Ok(hidden.clone()));
        assert_eq!(hidden_by_labels(&order, 9), Ok(hidden.clone()));
        assert_eq!(hidden_by_labels(&order, 10), Ok(BTreeSet::new()));
    }
    // A hide made after the observation time does not hide the record at that time.
    let later = LabelToken {
        created: 10,
        ..hide
    };
    assert_eq!(hidden_by_labels(&[later], 5), Ok(BTreeSet::new()));
    assert_eq!(hidden_by_labels(&[later], 10), Ok(hidden.clone()));
    // Two tokens that tie after the observation time do not block the known token.
    let tie = LabelToken {
        negated: true,
        ..later
    };
    assert_eq!(hidden_by_labels(&[hide, later, tie], 5), Ok(hidden.clone()));
    assert_eq!(
        hidden_by_labels(&[hide, later, tie], 10),
        Err(LabelError::Tie)
    );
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
        let read = Repository::read(bytes.as_slice(), LIMITS).expect("a repository");
        let fresh = Follower::new(&read).expect("a reopened revision");
        assert_eq!(
            shown(&fresh, &[]),
            clean(&revisions[index], &[]),
            "revision {index}"
        );
    }
}
