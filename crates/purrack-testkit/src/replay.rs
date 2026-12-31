// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! An HTTP exchange that answers from a file.

use core::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use purrack_exchange::{FetchError, Fetched, Fetching, Unavailable};
use purrdf_lex::json::{self, Limits, Object, Value};
use purrdf_sparql_eval::{
    HttpExchange, HttpExchangeRequest, HttpFailure, HttpOutcome, HttpResponse, HttpStatus,
    TrippedGovernor,
};
use thin_rust_ecdsa::p256::{Signature, VerifyingKey};

/// The file is no list of exchanges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayError {
    /// The exchange, counted from zero, or `None` for the file as a whole.
    pub exchange: Option<usize>,
    /// What is wrong.
    pub problem: String,
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.exchange {
            Some(index) => write!(f, "exchange {index}: {}", self.problem),
            None => f.write_str(&self.problem),
        }
    }
}

impl core::error::Error for ReplayError {}

/// The requests of a test and those of its file differ.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unmet {
    /// Each request that had no recorded answer, and how it differs from the file.
    pub unrecorded: Vec<String>,
    /// Each recorded request that never came.
    pub unused: Vec<String>,
}

impl fmt::Display for Unmet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the requests differ from the recorded ones")?;
        for request in &self.unrecorded {
            write!(f, "\n  not recorded: {request}")?;
        }
        for request in &self.unused {
            write!(f, "\n  not sent: {request}")?;
        }
        Ok(())
    }
}

impl core::error::Error for Unmet {}

/// An [`HttpExchange`] that answers from a file and opens no connection.
///
/// Each recorded exchange answers one request. Equal requests get their answers in
/// the order of the file, and different ones can come in any order. A request must
/// match in its method, target, headers and body. The order of the headers counts,
/// and the case of their names does not.
///
/// The exchange is implemented for `&Replay`, so that a test keeps the value and
/// can call [`finish`](Self::finish).
pub struct Replay {
    state: Mutex<State>,
}

/// Shows no recorded header value or body.
impl fmt::Debug for Replay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state();
        let requests = state.exchanges.iter();
        let requests: Vec<_> = requests.map(|item| item.request.to_string()).collect();
        f.debug_struct("Replay")
            .field("exchanges", &requests)
            .field("unrecorded", &state.unrecorded)
            .finish_non_exhaustive()
    }
}

struct State {
    exchanges: Vec<Exchange>,
    unrecorded: Vec<String>,
}

struct Exchange {
    request: Request,
    answer: Answer,
    used: bool,
}

#[derive(Clone)]
enum Answer {
    Response(HttpResponse),
    /// The host reached no server.
    Transport(String),
}

#[derive(PartialEq, Eq)]
struct Request {
    method: String,
    target: String,
    /// The names are in lower case.
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    /// The parts in which this request differs from `other`.
    fn differences(&self, other: &Self) -> Vec<&'static str> {
        let parts = [
            ("method", self.method == other.method),
            ("target", self.target == other.target),
            ("headers", self.headers == other.headers),
            ("body", self.body == other.body),
        ];
        let different = parts.into_iter().filter(|(_, same)| !same);
        different.map(|(name, _)| name).collect()
    }
}

impl fmt::Display for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.method, self.target)
    }
}

impl Replay {
    /// Read a file of recorded exchanges.
    ///
    /// # Errors
    /// [`ReplayError`] if the text is not JSON of the form that the documentation
    /// of the crate gives.
    pub fn from_json(text: &str) -> Result<Self, ReplayError> {
        let whole = |problem: &str| ReplayError {
            exchange: None,
            problem: problem.to_owned(),
        };
        // Of two members with one name, only the first would be seen.
        let limits = Limits {
            unique_members: true,
            ..Limits::DEFAULT
        };
        let file = json::read_with(text, limits).map_err(|error| whole(&error.to_string()))?;
        let list = file
            .as_object()
            .and_then(|file| file.get("exchanges"))
            .and_then(Value::as_array)
            .ok_or_else(|| whole("the file has no list \"exchanges\""))?;
        let exchanges = list.iter().enumerate().map(|(index, item)| {
            read_exchange(item).map_err(|problem| ReplayError {
                exchange: Some(index),
                problem,
            })
        });
        Ok(Self {
            state: Mutex::new(State {
                exchanges: exchanges.collect::<Result<_, _>>()?,
                unrecorded: Vec::new(),
            }),
        })
    }

    /// Check that every request was recorded and every recorded request came.
    ///
    /// Call this at the end of each test. A caller can hide the failure of a
    /// request, as `SERVICE SILENT` does, and this shows it. A request that its stop
    /// signal ended is not among them, because it was never matched.
    ///
    /// # Errors
    /// [`Unmet`] names the requests that differ.
    pub fn finish(self) -> Result<(), Unmet> {
        let state = self
            .state
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        let unused = state.exchanges.iter().filter(|exchange| !exchange.used);
        let unmet = Unmet {
            unused: unused
                .map(|exchange| exchange.request.to_string())
                .collect(),
            unrecorded: state.unrecorded,
        };
        if unmet == Unmet::default() {
            Ok(())
        } else {
            Err(unmet)
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // No step below leaves the state half changed.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl HttpExchange for &Replay {
    fn exchange(&self, request: HttpExchangeRequest<'_>) -> Result<HttpOutcome, HttpFailure> {
        if let Some(stop) = request.stop
            && let Some(cause) = stop.poll()
        {
            return Err(HttpFailure::Governed(TrippedGovernor::Stopped { cause }));
        }
        let headers = request.headers();
        let request = Request {
            method: request.method.as_str().to_owned(),
            target: request.target.to_owned(),
            headers: headers
                .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
                .collect(),
            body: request.body.to_vec(),
        };
        match self.answer(&request) {
            Ok(Answer::Response(response)) => Ok(HttpOutcome::Response(response)),
            Ok(Answer::Transport(message)) => Err(HttpFailure::Transport(message)),
            Err(problem) => Err(HttpFailure::Fault(problem)),
        }
    }
}

impl Replay {
    /// The recorded answer to `request`, or why there is none.
    fn answer(&self, request: &Request) -> Result<Answer, String> {
        let mut state = self.state();
        // A proof whose signature does not hold is no request of any server.
        let mut proofs = request.headers.iter().filter(|(name, _)| name == "dpop");
        let problem = match (proofs.next(), proofs.next()) {
            (Some(_), Some(_)) => Some("is not the only one"),
            (Some((_, proof)), None) => proof_problem(proof),
            (None, _) => None,
        };
        if let Some(problem) = problem {
            let problem = format!("{request}, whose proof {problem}");
            state.unrecorded.push(problem.clone());
            return Err(format!("not recorded: {problem}"));
        }
        let mut left = state.exchanges.iter_mut().filter(|exchange| !exchange.used);
        if let Some(exchange) = left.find(|exchange| exchange.request == *request) {
            exchange.used = true;
            return Ok(exchange.answer.clone());
        }
        let left = state.exchanges.iter().filter(|exchange| !exchange.used);
        let nearest = left
            .map(|exchange| (exchange.request.differences(request), &exchange.request))
            .min_by_key(|(different, _)| different.len());
        // A header can hold a credential, so the text names it and has no value.
        let problem = match nearest {
            Some((different, nearest)) => format!(
                "{request}, which differs from the recorded {nearest} in its {}",
                different.join(", ")
            ),
            None => format!("{request}, after the last recorded exchange"),
        };
        state.unrecorded.push(problem.clone());
        Err(format!("not recorded: {problem}"))
    }
}

/// Why a `DPoP` proof is refused, or `None` if its signature holds for the key in its header.
///
/// The header must be that of an ES256 proof by RFC 9449 section 4.2, with a P-256 key as its
/// `jwk`. The signature covers the header and the payload, as RFC 7515 section 5.1 gives them.
/// The claims are not read, because the recorded request holds the whole proof.
fn proof_problem(proof: &str) -> Option<&'static str> {
    let read = |part: &str| {
        let mut bytes = vec![0; thin_rust_base64::decoded_url_len(part.as_bytes()).ok()?];
        thin_rust_base64::decode_url_to_slice(part.as_bytes(), &mut bytes).ok()?;
        Some(bytes)
    };
    let Some((signed, signature)) = proof.rsplit_once('.') else {
        return Some("is not a signed text");
    };
    let Some((header, payload)) = signed.split_once('.') else {
        return Some("is not a signed text");
    };
    if read(payload).is_none() {
        return Some("has a payload that is not base64url");
    }
    let header = read(header).and_then(|bytes| {
        let text = String::from_utf8(bytes).ok()?;
        json::read(&text).ok()
    });
    let Some(header) = header.as_ref().and_then(Value::as_object) else {
        return Some("has no header");
    };
    let Some(jwk) = header.get("jwk").and_then(Value::as_object) else {
        return Some("has no key");
    };
    let is = |object: &Object, name: &str, value: &str| {
        object.get(name).and_then(Value::as_str) == Some(value)
    };
    if !is(header, "typ", "dpop+jwt") || !is(header, "alg", "ES256") {
        return Some("has a header that is not of an ES256 proof");
    }
    if !is(jwk, "kty", "EC") || !is(jwk, "crv", "P-256") {
        return Some("has a key that is not a P-256 point");
    }
    let coordinate = |name: &str| {
        let text = jwk.get(name).and_then(Value::as_str)?;
        <[u8; 32]>::try_from(read(text)?).ok()
    };
    let (Some(x), Some(y)) = (coordinate("x"), coordinate("y")) else {
        return Some("has a key that is not a P-256 point");
    };
    let mut compressed = [0; 33];
    compressed[0] = 2 | (y[31] & 1);
    compressed[1..].copy_from_slice(&x);
    let Ok(key) = VerifyingKey::from_bytes(&compressed) else {
        return Some("has a key that is not on P-256");
    };
    // The compressed form holds one bit of y, so the rest of the point must agree too.
    if key.coordinates() != (x, y) {
        return Some("has a key that is not on P-256");
    }
    let signature = read(signature).and_then(|bytes| <[u8; 64]>::try_from(bytes).ok());
    let Some(signature) = signature else {
        return Some("has no ES256 signature");
    };
    let holds = key.verify_any_s(signed.as_bytes(), &Signature::from_bytes(&signature));
    holds
        .is_err()
        .then_some("has a signature that does not hold")
}

/// The recorded answers as the bounded client of a host gives them.
///
/// The request is matched as for [`HttpExchange`], with any method of
/// [`Verb`](purrack_exchange::Verb). A body over `max_body` is refused as too large. The time
/// limit is not applied, since a recorded answer comes at once.
impl purrack_exchange::Fetch for &Replay {
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
        let headers = request.headers.iter();
        let recorded = self.answer(&Request {
            method: request.verb.as_str().to_owned(),
            target: request.url.to_owned(),
            headers: headers
                .map(|(name, value)| (name.to_ascii_lowercase(), (*value).to_owned()))
                .collect(),
            body: request.body.to_vec(),
        });
        let Ok(Answer::Response(response)) = recorded else {
            return Err(FetchError::Unavailable(Unavailable {
                what: "recorded answer",
            }));
        };
        let status = response.status.code();
        if response.body.len() > request.max_body {
            let head = Fetched {
                status,
                headers: response.headers,
                final_url: response.final_url,
                body: Vec::new(),
            };
            return Err(FetchError::TooLarge {
                limit: request.max_body,
                response: Box::new(head),
            });
        }
        Ok(Fetched {
            status,
            headers: response.headers,
            final_url: response.final_url,
            body: response.body,
        })
    }
}

fn read_exchange(item: &Value) -> Result<Exchange, String> {
    let item = object(item, "the exchange", &["request", "response", "transport"])?;
    let request = item.get("request").ok_or("the request is missing")?;
    let request = object(
        request,
        "the request",
        &["method", "target", "headers", "body", "bodyHex"],
    )?;
    let request = Request {
        method: text(request, "method")?.ok_or("the method is missing")?,
        target: text(request, "target")?.ok_or("the target is missing")?,
        headers: read_headers(request)?
            .into_iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value))
            .collect(),
        body: read_body(request)?,
    };
    let answer = match (item.get("response"), text(item, "transport")?) {
        (Some(response), None) => Answer::Response(read_response(response)?),
        (None, Some(message)) => Answer::Transport(message),
        _ => return Err("needs either \"response\" or \"transport\"".to_owned()),
    };
    Ok(Exchange {
        request,
        answer,
        used: false,
    })
}

fn read_response(response: &Value) -> Result<HttpResponse, String> {
    let names = ["status", "headers", "body", "bodyHex", "finalUrl"];
    let response = object(response, "the response", &names)?;
    let status = response
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|status| HttpStatus::new(u16::try_from(status).ok()?))
        .ok_or("the status is no number from 100 to 599")?;
    let mut read = HttpResponse::new(status, read_body(response)?);
    read.headers = read_headers(response)?;
    read.final_url = text(response, "finalUrl")?;
    Ok(read)
}

/// The members of `value`, which has none but `names`.
fn object<'a>(value: &'a Value, what: &str, names: &[&str]) -> Result<&'a Object, String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("{what} is no object"))?;
    match object
        .iter()
        .find(|(name, _)| !names.contains(&name.as_str()))
    {
        Some((name, _)) => Err(format!("{what} has the unknown member {name:?}")),
        None => Ok(object),
    }
}

fn text(object: &Object, name: &str) -> Result<Option<String>, String> {
    match object.get(name) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("{name:?} is no text")),
    }
}

fn read_headers(object: &Object) -> Result<Vec<(String, String)>, String> {
    let Some(headers) = object.get("headers") else {
        return Ok(Vec::new());
    };
    let pair = |header: &Value| match header.as_array().map(Vec::as_slice) {
        Some([Value::String(name), Value::String(value)]) => Some((name.clone(), value.clone())),
        _ => None,
    };
    headers
        .as_array()
        .and_then(|headers| headers.iter().map(pair).collect())
        .ok_or_else(|| "\"headers\" is no list of pairs of a name and a value".to_owned())
}

fn read_body(object: &Object) -> Result<Vec<u8>, String> {
    match (text(object, "body")?, text(object, "bodyHex")?) {
        (None, None) => Ok(Vec::new()),
        (Some(body), None) => Ok(body.into_bytes()),
        (None, Some(digits)) => {
            read_hex(&digits).ok_or_else(|| "\"bodyHex\" has no pairs of digits".to_owned())
        }
        (Some(_), Some(_)) => Err("needs \"body\" or \"bodyHex\" and not both".to_owned()),
    }
}

fn read_hex(digits: &str) -> Option<Vec<u8>> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let pairs = digits.as_bytes().chunks(2).map(|pair| match pair {
        [high, low] => u8::try_from(digit(*high)? << 4 | digit(*low)?).ok(),
        _ => None,
    });
    pairs.collect()
}
