#!/bin/sh
# Standalone component validation inside the verified Linux CI boundary.
set -eu
task_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$task_root"
receipts="${1:?receipt directory required}"
scratch="${2:?private scratch directory required}"
export PYTHONPATH="$task_root/validation/rfc3161/tests:$task_root/python:$task_root"
/usr/bin/cc -std=c11 -Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 -fPIE -pie \
  -Wl,-z,relro,-z,now audit/rfc3161_info.c -lcrypto -o audit/rfc3161_info
/usr/bin/cc -std=c11 -Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 -fPIE -pie \
  -Wl,-z,relro,-z,now validation/rfc3161/tests/make_memory_tsa_vectors.c -lcrypto -o validation/rfc3161/tests/make_memory_tsa_vectors
unit=0
python3 validation/rfc3161/validation_evidence.py unit "$receipts/unit-cases.json" || unit=$?
integration=0
python3 -m pytest -q -p no:cacheprovider --confcutdir=validation/rfc3161 \
  --basetemp "$scratch/pytest" --junitxml "$scratch/native-export.xml" \
  validation/rfc3161/tests/test_export_timestamp_review.py || integration=$?
python3 validation/rfc3161/validation_evidence.py export "$scratch/native-export.xml" "$integration" \
  > "$receipts/export-cases.json"
test "$unit" -eq 0
