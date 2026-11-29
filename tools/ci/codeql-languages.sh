#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -euo pipefail

everything() {
    echo 'languages=["actions","c-cpp","python","rust"]'
    echo query_tests=true
    return 0
}

classify() {
    local file seen=0 cpp=false python=false rust=false queries=false
    while IFS= read -r file; do
        [[ -n "$file" ]] || continue
        seen=1
        case "$file" in
        .github/codeql/* | .github/workflows/codeql.yml)
            queries=true
            ;;
        *.rs | */Cargo.toml | */Cargo.lock | */rust-toolchain* | */.cargo/* | \
            rust/vendor/*)
            rust=true
            ;;
        *.c | *.cc | *.cpp | *.cxx | *.h | *.hh | *.hpp | *.hxx | vendor/*)
            cpp=true
            ;;
        *.py)
            python=true
            ;;
        *) ;;
        esac
    done
    if [[ "$seen" -eq 0 || "$queries" = true ]]; then
        everything
        return 0
    fi
    local languages='"actions"'
    [[ "$cpp" = false ]] || languages+=',"c-cpp"'
    [[ "$python" = false ]] || languages+=',"python"'
    [[ "$rust" = false ]] || languages+=',"rust"'
    echo "languages=[$languages]"
    echo query_tests=false
    return 0
}

if [[ "${1:-}" = --classify ]]; then
    classify
    exit 0
fi

event=$(printenv EVENT || true)
if [[ "$event" != pull_request ]]; then
    everything
    exit 0
fi

if ! files=$(git diff --name-only HEAD^1 HEAD); then
    echo "codeql-languages: diff unreadable; analysing everything" >&2
    everything
    exit 0
fi
classify <<<"$files"
