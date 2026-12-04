#!/usr/bin/env bash
# rag-content-guard ships in two languages. The rules and the shared test cases live in
# js and are copied into the Python package. Both test suites fail if the copies differ.
set -euo pipefail
cd "$(dirname "$0")/.."
cp js/rules/rules.json python/src/rag_content_guard/rules.json
cp js/test/fixtures/cases.json python/tests/cases.json
cp js/test/fixtures/hidden.docx js/test/fixtures/clean.docx python/tests/
echo "rag-content-guard rules and shared cases synced"
