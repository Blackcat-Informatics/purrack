// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The parts that the grammars of RFC 9110 share.

use super::HeaderError;

/// Reads a field value from left to right.
#[derive(Clone)]
pub(super) struct Reader<'a> {
    value: &'a str,
    rest: &'a str,
}

const fn is_token(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '*'
                | '+'
                | '-'
                | '.'
                | '^'
                | '_'
                | '`'
                | '|'
                | '~'
        )
}

impl<'a> Reader<'a> {
    pub(super) const fn new(value: &'a str) -> Self {
        Self { value, rest: value }
    }

    pub(super) const fn at(&self) -> usize {
        self.value.len() - self.rest.len()
    }

    pub(super) const fn error(&self, expected: &'static str) -> HeaderError {
        HeaderError {
            expected,
            at: self.at(),
        }
    }

    pub(super) const fn is_done(&self) -> bool {
        self.rest.is_empty()
    }

    pub(super) fn take_while(&mut self, accept: impl Fn(char) -> bool) -> &'a str {
        let len = self.rest.find(|c| !accept(c)).unwrap_or(self.rest.len());
        let (taken, rest) = self.rest.split_at(len);
        self.rest = rest;
        taken
    }

    /// Skip spaces and tabs. Return whether there were any.
    pub(super) fn space(&mut self) -> bool {
        !self.take_while(|c| matches!(c, ' ' | '\t')).is_empty()
    }

    pub(super) fn eat(&mut self, text: &str) -> bool {
        self.rest
            .strip_prefix(text)
            .map(|rest| self.rest = rest)
            .is_some()
    }

    pub(super) fn expect(&mut self, text: &str, expected: &'static str) -> Result<(), HeaderError> {
        let error = self.error(expected);
        self.eat(text).then_some(()).ok_or(error)
    }

    pub(super) fn end(&mut self) -> Result<(), HeaderError> {
        self.space();
        self.is_done()
            .then_some(())
            .ok_or_else(|| self.error("the end of the value"))
    }

    pub(super) fn at_token(&self) -> bool {
        self.rest.starts_with(is_token)
    }

    pub(super) fn token(&mut self, expected: &'static str) -> Result<&'a str, HeaderError> {
        let error = self.error(expected);
        Some(self.take_while(is_token))
            .filter(|token| !token.is_empty())
            .ok_or(error)
    }

    /// A token or a quoted string, without its quotation.
    pub(super) fn value(&mut self) -> Result<String, HeaderError> {
        if !self.eat("\"") {
            return self.token("a token or a quoted string").map(str::to_owned);
        }
        let is_text = |c: char| c == '\t' || !c.is_ascii_control();
        let mut out = String::new();
        loop {
            out.push_str(self.take_while(|c| is_text(c) && !matches!(c, '"' | '\\')));
            if self.eat("\"") {
                return Ok(out);
            }
            self.expect("\\", "the closing quotation mark")?;
            let error = self.error("a character to escape");
            let mut rest = self.rest.chars();
            out.push(rest.next().filter(|&c| is_text(c)).ok_or(error)?);
            self.rest = rest.as_str();
        }
    }

    /// Go past the semicolon before a parameter, if one follows.
    pub(super) fn semicolon(&mut self) -> bool {
        let mut ahead = self.clone();
        ahead.space();
        let found = ahead.eat(";");
        if found {
            ahead.space();
            *self = ahead;
        }
        found
    }

    /// Check that the item ends here.
    pub(super) fn end_item(&self) -> Result<(), HeaderError> {
        let mut ahead = self.clone();
        ahead.space();
        (ahead.is_done() || ahead.eat(","))
            .then_some(())
            .ok_or_else(|| ahead.error("a comma"))
    }

    /// Go to the next item of a list. Return whether there is one. Empty items
    /// count for nothing.
    pub(super) fn next_item(&mut self, first: bool) -> Result<bool, HeaderError> {
        self.space();
        let mut separated = first;
        while self.eat(",") {
            separated = true;
            self.space();
        }
        if self.is_done() {
            Ok(false)
        } else if separated {
            Ok(true)
        } else {
            Err(self.error("a comma"))
        }
    }
}
