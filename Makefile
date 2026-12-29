# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

.PHONY: check precommit policy documents format rust wasm

check: policy rust wasm

precommit: policy format documents

policy:
	python3 -B tools/check.py
	python3 -B -m unittest discover -s tools

documents:
	git ls-files -z '*.md' | xargs -0 text-check
	git ls-files -z '*.md' | xargs -0 prose-check

format:
	cargo fmt --all --check

rust: format
	cargo clippy --locked --workspace --all-targets -- -D warnings
	cargo test --locked --workspace

# The first command shows that the libraries need no host. The second runs the
# tests of the native build as WebAssembly.
wasm:
	cargo check --locked --workspace --lib --target wasm32-unknown-unknown
	CARGO_TARGET_WASM32_WASIP1_RUNNER='node --no-warnings $(CURDIR)/tools/run-wasi.mjs' \
		cargo test --locked --workspace --target wasm32-wasip1 --tests
