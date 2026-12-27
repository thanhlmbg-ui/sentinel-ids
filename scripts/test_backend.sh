#!/usr/bin/env bash
# Chạy song song từng file test (mỗi file một kho lưu trữ tạm riêng).
cd "$(dirname "$0")/../backend"; export PYTHONIOENCODING=utf-8; T=$(mktemp -d); rc=0; declare -A P
for f in tests/test_*.py; do .venv/Scripts/python -m pytest -q "$f" --tb=short -p no:cacheprovider --show-capture=no -W ignore::DeprecationWarning >"$T/$(basename $f).log" 2>&1 & P[$f]=$!; done
for f in "${!P[@]}"; do wait ${P[$f]} || { rc=1; echo "== $f"; tail -40 "$T/$(basename $f).log"; }; echo "$f: $(tail -1 "$T/$(basename $f).log")"; done
rm -rf "$T"; exit $rc
