# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

.PHONY: check precommit documents

check:
	python3 -B tools/check.py
	python3 -B -m unittest discover -s tools

precommit: check documents

documents:
	git ls-files -z '*.md' | xargs -0 text-check
	git ls-files -z '*.md' | xargs -0 prose-check
