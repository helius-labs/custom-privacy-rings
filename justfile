# Zolana custom rings workspace
set dotenv-load

# zolana's recipes run inside the submodule, `just zolana::build-programs`.
mod zolana

export RUST_BACKTRACE := env_var_or_default("RUST_BACKTRACE", "0")
sbf-tools-version := env_var_or_default("SBF_TOOLS_VERSION", "v1.54")

# Per-clone port isolation, the same scheme and .env as zolana's justfile.
export ZOLANA_PORT_OFFSET := env_var_or_default("ZOLANA_PORT_OFFSET", "0")
localnet-rpc-port := env_var_or_default("ZOLANA_LOCALNET_RPC_PORT", `echo $((8899 + ${ZOLANA_PORT_OFFSET:-0}))`)
localnet-photon-port := env_var_or_default("ZOLANA_LOCALNET_PHOTON_PORT", `echo $((8784 + ${ZOLANA_PORT_OFFSET:-0}))`)
localnet-prover-port := env_var_or_default("ZOLANA_LOCALNET_PROVER_PORT", `echo $((3001 + ${ZOLANA_PORT_OFFSET:-0}))`)
localnet-ring-rpc-port := env_var_or_default("ZOLANA_LOCALNET_RING_RPC_PORT", `echo $((8785 + ${ZOLANA_PORT_OFFSET:-0}))`)
localnet-kms-port := env_var_or_default("ZOLANA_LOCALNET_KMS_PORT", `echo $((8787 + ${ZOLANA_PORT_OFFSET:-0}))`)
localnet-kms-endpoint := "127.0.0.1:" + localnet-kms-port
localnet-ring-indexer-port := env_var_or_default("ZOLANA_LOCALNET_RING_INDEXER_PORT", `echo $((8786 + ${ZOLANA_PORT_OFFSET:-0}))`)
stop-localnet-backends := "for port in " + localnet-rpc-port + " $((" + localnet-rpc-port + " + 1)); do lsof -t -i tcp:$port -s tcp:listen 2>/dev/null | xargs kill -9 2>/dev/null || true; done"
localnet-rpc-url := env_var_or_default("ZOLANA_LOCALNET_URL", "http://127.0.0.1:" + localnet-rpc-port)
localnet-photon-url := env_var_or_default("ZOLANA_LOCALNET_PHOTON_URL", "http://127.0.0.1:" + localnet-photon-port)
# Clients read Photon through the ring indexer.
localnet-ring-indexer-url := env_var_or_default("ZOLANA_LOCALNET_RING_INDEXER_URL", "http://127.0.0.1:" + localnet-ring-indexer-port)
localnet-prover-url := env_var_or_default("ZOLANA_PROVER_URL", "http://127.0.0.1:" + localnet-prover-port)
photon-bin := env_var_or_default("ZOLANA_PHOTON_BIN", "target/debug/photon")
export RING_INDEXER_BIN := env_var_or_default("RING_INDEXER_BIN", justfile_directory() / "target/debug/ring-indexer")
# join keeps an absolute ZOLANA_SPP_KEYS_DIR as given.
spp-keys-dir := join(justfile_directory(), env_var_or_default("ZOLANA_SPP_KEYS_DIR", "zolana/prover/server/proving-keys"))
ring-keys-lock := "prover/ring/proving-keys.lock"
spp-keys-lock := "zolana/prover/server/prover/provingkeys/proving-keys.lock"
spp-ring-keys := "transfer_ring_1_2.key transfer_ring_2_2.key"
custom-ring-keys := `python3 -c "import json;print(' '.join(sorted(json.load(open('prover/ring/proving-keys.lock'))['keys'])))"`

export ZOLANA_PROVER_URL := localnet-prover-url
export PROVER_INDEXER_URL := localnet-ring-indexer-url
# Every prover a recipe here starts is the ring prover.
# Any genesis address works, the shared ring binary serves it.
export PROVER_BIN := justfile_directory() / "target/prover-server"
# Mirrored by GENESIS_PROGRAMS in cli/src/commands/ring/localnet.rs.
ring-genesis-programs := "--sbf-program rnGSTosTQ9gToNQP44THEZph8xtBtuGa5FEwzhKrWjL target/deploy/storage_program.so"
sdk-lib-crates := "zolana-ring-client zolana-ring-indexer zolana-ring-keys zolana-ring-transaction zolana-secret-file zolana-operator-custody zolana-ring-rpc ring-service-core ring-writer ring-audit ring-cosigner ring-relay custom-ring-cli zolana-cli-common ring-xtask custom-ring-interface zolana-ring-policy zolana-ring-member-registry"

default:
    @just --list

# === Build ===

build-programs: build-spp-programs build-ring-program

build-test-programs: build-spp-programs build-test-ring-program

# Only the zolana programs the ring stack deploys.
build-spp-programs:
    #!/usr/bin/env bash
    set -euo pipefail
    [[ -z "${ZOLANA_PREBUILT:-}" ]] || exit 0
    cd zolana
    for program in user-registry shielded-pool; do
        SBF_TOOLS_VERSION={{sbf-tools-version}} tools/build-programs.sh \
            --manifest-path "programs/$program/Cargo.toml" -- --locked --features bpf-entrypoint
    done

build-ring-program: build-storage-program
    #!/usr/bin/env bash
    [[ -z "${ZOLANA_PREBUILT:-}" ]] || exit 0
    SBF_TOOLS_VERSION={{sbf-tools-version}} zolana/tools/build-programs.sh \
        --manifest-path programs/custom-ring/Cargo.toml -- --locked --features bpf-entrypoint

build-test-ring-program: build-test-storage-program
    #!/usr/bin/env bash
    [[ -z "${ZOLANA_PREBUILT:-}" ]] || exit 0
    SBF_TOOLS_VERSION={{sbf-tools-version}} zolana/tools/build-programs.sh \
        --manifest-path programs/custom-ring/Cargo.toml -- --locked --features bpf-entrypoint,insecure-test-setup

# The ring's bump allocator peak.
build-ring-heap-report:
    SBF_TOOLS_VERSION={{sbf-tools-version}} zolana/tools/build-programs.sh \
        --manifest-path programs/custom-ring/tests/heap-report/Cargo.toml -- --locked --features insecure-test-setup

build-storage-program:
    #!/usr/bin/env bash
    set -euo pipefail
    [[ -z "${ZOLANA_PREBUILT:-}" ]] || exit 0
    SBF_TOOLS_VERSION={{sbf-tools-version}} zolana/tools/build-programs.sh \
        --manifest-path programs/storage/Cargo.toml -- --locked --features bpf-entrypoint
    SBF_TOOLS_VERSION={{sbf-tools-version}} zolana/tools/build-programs.sh \
        --manifest-path programs/storage/tests/cpi-owner/Cargo.toml -- --locked
    SBF_TOOLS_VERSION={{sbf-tools-version}} zolana/tools/build-programs.sh \
        --manifest-path examples/enrollment-vault/Cargo.toml -- --locked

build-test-storage-program:
    #!/usr/bin/env bash
    set -euo pipefail
    [[ -z "${ZOLANA_PREBUILT:-}" ]] || exit 0
    SBF_TOOLS_VERSION={{sbf-tools-version}} zolana/tools/build-programs.sh \
        --manifest-path programs/storage/Cargo.toml -- --locked --features bpf-entrypoint,insecure-test-setup
    SBF_TOOLS_VERSION={{sbf-tools-version}} zolana/tools/build-programs.sh \
        --manifest-path programs/storage/tests/cpi-owner/Cargo.toml -- --locked
    SBF_TOOLS_VERSION={{sbf-tools-version}} zolana/tools/build-programs.sh \
        --manifest-path examples/enrollment-vault/Cargo.toml -- --locked

# Skipped when ZOLANA_SPP_PROGRAM_SO and ZOLANA_USER_REGISTRY_SO name builds.
_spp-programs:
    #!/usr/bin/env bash
    set -euo pipefail
    [[ -n "${ZOLANA_SPP_PROGRAM_SO:-}" && -n "${ZOLANA_USER_REGISTRY_SO:-}" ]] && exit 0
    {{just_executable()}} build-spp-programs

# zolana's Photon, skipped when ZOLANA_PHOTON_BIN names a build.
build-photon:
    #!/usr/bin/env bash
    [[ -z "${ZOLANA_PREBUILT:-}" && -z "${ZOLANA_PHOTON_BIN:-}" ]] || exit 0
    cargo build --locked --manifest-path zolana/Cargo.toml -p photon-indexer --bin photon \
        --features surfpool-fixture --target-dir target

# The fixture features only act under ZOLANA_RING_SURFPOOL_FIXTURE=1.
# Surfpool reads `minContextSlot` as an entry slot floor.
# Keep the feature bare, a `zolana-ring-rpc/` prefix names the crate's dev-dependency on itself.
build-ring-tools:
    #!/usr/bin/env bash
    [[ -z "${ZOLANA_PREBUILT:-}" ]] || exit 0
    cargo build --locked -p ring-indexer -p custom-ring-cli -p zolana-ring-rpc \
        --features surfpool-fixture,custom-ring-interface/insecure-test-setup --target-dir target

build-zolana-tools: zolana::build-cli
    cargo build --locked --manifest-path zolana/Cargo.toml -p xtask --target-dir zolana/target

# The zolana and ring clis, the prover server, xtask, Photon, the ring indexer and the ring rpc.
build-localnet-tools: build-zolana-tools build-prover-server build-photon build-ring-tools

build-localnet-archive dir="target/nextest-archives":
    mkdir -p {{dir}}
    cargo nextest archive --locked -p custom-ring-test-validator --features custom-ring-interface/insecure-test-setup --test ring --test shared_sources --test policy_rules --test policy_repin --archive-file {{dir}}/custom-ring-test-validator.tar.zst

build-localnet-proofs-archive dir="target/nextest-archives":
    mkdir -p {{dir}}/proofs
    cargo nextest archive --locked -p custom-ring-test-validator --features proofs,custom-ring-interface/insecure-test-setup --test ring --archive-file {{dir}}/proofs/custom-ring-test-validator.tar.zst

# === Tests ===

# Everything that needs nothing running.
test-hermetic: test-program-fast test-sdk-libs test-ring-indexer

test-program-fast: build-test-programs
    cargo nextest run --locked -p custom-ring-test-validator --features custom-ring-interface/insecure-test-setup --lib --test rules --test storage_lifecycle

test-sdk-libs:
    cargo nextest run --locked {{prepend("-p ", sdk-lib-crates)}} --features custom-ring-interface/insecure-test-setup

test-ring-indexer:
    cargo nextest run --locked -p ring-indexer --features custom-ring-interface/insecure-test-setup

# The Xark test program of a ring, its circuit, insecure test key and verifier module, then its hermetic tests.
test-zk-ring-program: build-zk-ring-circuits
    git diff --exit-code -- program-tests/zk-ring-program/src/verifier
    cargo nextest run --locked -p zk-ring-program --features circuits,custom-ring-interface/insecure-test-setup

build-zk-ring-program:
    #!/usr/bin/env bash
    [[ -z "${ZOLANA_PREBUILT:-}" ]] || exit 0
    SBF_TOOLS_VERSION={{sbf-tools-version}} zolana/tools/build-programs.sh \
        --manifest-path program-tests/zk-ring-program/Cargo.toml -- --locked --features bpf-entrypoint

# The two Xark circuits and their insecure test keys under target/zk/zk-ring-program.
build-zk-ring-circuits: zolana::build-cli
    #!/usr/bin/env bash
    [[ -z "${ZOLANA_PREBUILT:-}" ]] || exit 0
    zolana/target/debug/zolana build-zk-program --test --manifest-path program-tests/zk-ring-program/Cargo.toml --skip-wasm --skip-sbf

# The Postgres store tests of the indexer and Ring RPC, over a scratch cluster gone at the end.
test-postgres:
    #!/usr/bin/env bash
    set -euo pipefail
    work="$(mktemp -d)"
    port=$((25432 + ${ZOLANA_PORT_OFFSET:-0}))
    initdb -D "$work/data" -U postgres -A trust -E UTF8 >/dev/null
    trap 'pg_ctl -D "$work/data" -m fast stop >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
    pg_ctl -D "$work/data" -w -l "$work/log" -o "-p $port -c listen_addresses=127.0.0.1 -c unix_socket_directories=''" start >/dev/null
    for database in ring_indexer ring_rpc; do
        createdb -h 127.0.0.1 -p "$port" -U postgres "$database"
    done
    export RING_INDEXER_TEST_POSTGRES_URL="postgres://postgres@127.0.0.1:$port/ring_indexer"
    cargo test --locked -p ring-indexer --lib --features surfpool-fixture,custom-ring-interface/insecure-test-setup -- --ignored
    RING_RPC_TEST_POSTGRES_URL="postgres://postgres@127.0.0.1:$port/ring_rpc" {{just_executable()}} test-ring-rpc-postgres

# The Ring RPC store tests on the Postgres database RING_RPC_TEST_POSTGRES_URL names.
test-ring-rpc-postgres:
    #!/usr/bin/env bash
    set -euo pipefail
    : "${RING_RPC_TEST_POSTGRES_URL:?}"
    # One store, one test at a time.
    cargo test --locked -p ring-service-core -p ring-writer -p ring-audit -p ring-cosigner -p ring-relay --lib --features custom-ring-interface/insecure-test-setup -- --test-threads=1 --include-ignored postgres relay_reservations
    cargo test --locked -p zolana-ring-rpc --test relay_service --features custom-ring-interface/insecure-test-setup -- --test-threads=1
    cargo test --locked -p zolana-ring-rpc --test audit_service --features custom-ring-interface/insecure-test-setup -- --test-threads=1 --ignored

# Custom-ring lifecycle on a local validator (program-tests/custom-ring/tests/ring.rs).
test-custom-ring-validator filter="all()" *args: fetch-custom-ring-keys build-prover-server build-test-programs build-photon build-ring-tools zolana::build-cli ensure-smart-account ensure-surfpool
    #!/usr/bin/env bash
    set -euo pipefail
    program_ids=$(cd zolana && tools/ci/xtask.sh program-ids)
    eval "$program_ids"
    : "${SHIELDED_POOL_PROGRAM_ID:?xtask did not emit SHIELDED_POOL_PROGRAM_ID}"
    export SHIELDED_POOL_PROGRAM_ID
    ZOLANA_SPP_KEYS_DIR="{{spp-keys-dir}}" bash tools/test-ring-controls.sh ring --features custom-ring-interface/insecure-test-setup -E '{{filter}}' {{args}}

# A plain program's PDA spends a ring note through CPI.
test-custom-ring-program-owner *args:
    @{{just_executable()}} test-custom-ring-validator 'test(a_program_pda)' {{args}}

# The Xark program creates and updates its ring note under Ring RPC approvals, then the auditor checks it.
test-custom-ring-program-update *args: build-zk-ring-program build-zk-ring-circuits
    #!/usr/bin/env bash
    set -euo pipefail
    # The archive with the proofs feature sits one level below the plain one.
    export ZOLANA_NEXTEST_ARCHIVE_DIR="${ZOLANA_NEXTEST_ARCHIVE_DIR:+$ZOLANA_NEXTEST_ARCHIVE_DIR/proofs}"
    {{just_executable()}} test-custom-ring-validator 'test(program_update::)' --features proofs {{args}}

test-custom-ring-sanity *args:
    @{{just_executable()}} test-custom-ring-validator 'test(sanity)' {{args}}

# Two-ring shared policy source lifecycle on a local validator.
test-custom-ring-shared: (_custom-ring-suite "shared_sources")

# Policy rule lifecycle over the rule table pinned from ring.toml.
test-custom-ring-rules: (_custom-ring-suite "policy_rules")

# UpdatePolicy rewrites the rule table of a live ring.
test-custom-ring-repin: (_custom-ring-suite "policy_repin")

# One real key proven in a scratch export of HEAD.
one-key-validation key="custom-ring-transfer-2-in24-w4-s4" test="one_key" spp_key="" keys_dir="":
    #!/usr/bin/env bash
    set -euo pipefail
    git diff --quiet HEAD -- . ':(exclude)zolana' || { echo "Commit the tree, the run exports HEAD" >&2; exit 1; }
    git -C zolana diff --quiet HEAD || { echo "Commit zolana, the run exports its HEAD" >&2; exit 1; }
    run="{{justfile_directory()}}/target/one-key/$(git rev-parse --short=12 HEAD)-$(git -C zolana rev-parse --short=12 HEAD)"
    tree="$run/tree" keys='{{keys_dir}}'
    mkdir -p "$run" "${keys:=$run/keys}/.setup"
    keys="$(cd "$keys" && pwd)"
    key='{{key}}'
    file="${key//-/_}.key"
    module="${file#custom_ring_}"
    module="${module%.key}_verifying_key.rs"
    lock=prover/ring/proving-keys.lock
    if [[ ! -d "$tree" ]]; then
        rm -rf "$tree.partial"
        mkdir -p "$tree.partial/zolana"
        git archive HEAD | tar -x -C "$tree.partial"
        git -C zolana archive HEAD | tar -x -C "$tree.partial/zolana"
        # The build script resolves each root through git.
        git init -q "$tree.partial"
        git init -q "$tree.partial/zolana"
        jq '.keys = {}' "$tree.partial/$lock" > "$tree.partial/$lock.empty"
        mv "$tree.partial/$lock.empty" "$tree.partial/$lock"
        mv "$tree.partial" "$tree"
    fi
    cd "$tree"
    if [[ ! -s "$keys/$file" ]]; then
        (cd prover && go run ./cmd/prover "setup-$key" --output "$keys/.setup/$file" --vk-out "$keys/$key.vk.bin")
        mv "$keys/.setup/$file" "$keys/$file"
    fi
    cargo run --locked -q --manifest-path zolana/Cargo.toml -p xtask -- bsb22-vk "$keys/$key.vk.bin" "$keys/$file" \
        "$tree/program-libs/interface/src/verifying_keys/transfer" "$module" --insecure-test-setup
    jq --arg name "$file" --arg sha256 "$(shasum -a 256 "$keys/$file" | awk '{ print $1 }')" \
        --argjson size "$(wc -c < "$keys/$file")" \
        '.keys[$name] = { sha256: $sha256, size: $size, source: "release" }' "$lock" > "$run/lock"
    cp "$run/lock" "$lock"
    python3 tools/generate_ring_keys.py --allow-missing
    {{just_executable()}} build-ring-heap-report
    env -u RING_INDEXER_BIN ZOLANA_SPP_KEYS_DIR="$keys" RING_EXTRA_SPP_KEY='{{spp_key}}' \
        CUSTOM_RING_PROGRAM_SO="$tree/target/deploy/ring_heap_report.so" \
        {{just_executable()}} test-custom-ring-validator 'test({{test}})' --features proofs

_custom-ring-suite test: fetch-custom-ring-keys build-prover-server build-test-programs build-photon build-ring-tools zolana::build-cli ensure-smart-account ensure-surfpool
    #!/usr/bin/env bash
    set -euo pipefail
    program_ids=$(cd zolana && tools/ci/xtask.sh program-ids)
    eval "$program_ids"
    : "${SHIELDED_POOL_PROGRAM_ID:?xtask did not emit SHIELDED_POOL_PROGRAM_ID}"
    export SHIELDED_POOL_PROGRAM_ID
    ZOLANA_SPP_KEYS_DIR="{{spp-keys-dir}}" bash tools/test-ring-controls.sh {{test}} --features custom-ring-interface/insecure-test-setup

# === Pinned localnet binaries ===

# zolana dumps the Squads program from mainnet, an upgrade there fails here until the pin moves.
smart-account-sha256 := "1c95bd7be140589d2aec38a85d7ecfe70ec69639277f622c898f821ab1d636fa"
# Per platform, a zolana bump that moves `surfpool-release-tag` moves these.
surfpool-sha256 := if os() + "-" + arch() == "linux-x86_64" { "b26055c302b8b47ff6fb4fa633a6b34111f5b1b37222f889295375ec93c10f31" } else if os() + "-" + arch() == "macos-aarch64" { "41182ea7d4c7f0b293e3336730817ff04d388f4054ce59b2f4b153844d1e05b7" } else if os() + "-" + arch() == "macos-x86_64" { "25ffdd4d40ae899a11d33252729afa72557eedf37b0506f643e368fa37c38a45" } else { "" }

ensure-smart-account: zolana::ensure-smart-account
    echo "{{smart-account-sha256}}  zolana/target/deploy/squads_smart_account_program.so" | shasum -a 256 -c -

# A binary named by SURFPOOL_BIN is the caller's own.
ensure-surfpool: zolana::ensure-surfpool
    #!/usr/bin/env bash
    set -euo pipefail
    [[ -z "${SURFPOOL_BIN:-}" ]] || exit 0
    [[ -n "{{surfpool-sha256}}" ]] || { echo "no surfpool digest is pinned for {{os()}}-{{arch()}}" >&2; exit 1; }
    echo "{{surfpool-sha256}}  zolana/target/tools/surfpool" | shasum -a 256 -c -

# === Keys ===

# zolana's prover, built from the ring Go module.
build-prover-server:
    #!/usr/bin/env bash
    [[ -z "${ZOLANA_PREBUILT:-}" ]] || exit 0
    mkdir -p target
    cd prover && sh ../zolana/prover/server/build-release.sh ../target/prover-server ./cmd/prover

# Go circuit and proof tests.
test-custom-ring:
    cd prover && go test -p 1 ./... -count=1 -timeout 50m

# Ring keys and transfer shapes must match their lockfiles.
fetch-custom-ring-keys:
    #!/usr/bin/env bash
    set -euo pipefail
    keys_dir="{{spp-keys-dir}}"
    mkdir -p "$keys_dir"
    temp_dir="$(mktemp -d)"
    trap 'rm -rf "$temp_dir"' EXIT
    pinned() {
        python3 -c 'import json, sys; key = json.load(open(sys.argv[1]))["keys"][sys.argv[2]]; print(key["sha256"], key["size"])' "$1" "$2"
    }
    digest() {
        shasum -a 256 "$1" | awk '{ print $1 }'
    }
    retry() {
        local delay=5 attempt
        for attempt in 1 2 3 4 5 6; do
            "$@" && return
            ((attempt < 6)) || return 1
            echo "attempt $attempt failed, retrying in ${delay}s" >&2
            sleep "$delay"
            delay=$((delay * 2))
        done
    }
    curl_get() {
        curl -fsSL --connect-timeout 10 --max-time 900 "$1" -o "$2"
    }
    release_url="${ZOLANA_RING_KEYS_URL:-$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["release"])' "{{ring-keys-lock}}")}"
    release_repo="" release_tag=""
    # A token reads the release through the authenticated asset API, a mirror or no token takes plain HTTPS.
    if [[ -n "${GH_TOKEN:-}" && "$release_url" =~ ^https://github\.com/([^/]+/[^/]+)/releases/download/([^/]+)$ ]]; then
        release_repo="${BASH_REMATCH[1]}" release_tag="${BASH_REMATCH[2]}"
    fi
    ring_get() {
        if [[ -n "$release_repo" ]]; then
            gh release download "$release_tag" --repo "$release_repo" --pattern "$1" --output "$2" --clobber
        else
            curl_get "$release_url/$1" "$2"
        fi
    }
    spp_lock="{{spp-keys-lock}}"
    spp_url="${ZOLANA_PROVING_KEYS_URL:-https://d3gbdb0egjwcw9.cloudfront.net}/$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["prefix"])' "$spp_lock")"
    spp_get() {
        curl_get "$spp_url/$1" "$2"
    }
    # A body of another size retries, the pinned size with another digest fails at once.
    sized_get() {
        local get="$1" name="$2" size="$3"
        "$get" "$name" "$temp_dir/$name" && [[ "$(wc -c < "$temp_dir/$name" | tr -d ' ')" == "$size" ]]
    }
    fetch() {
        local get="$1" lock="$2" name="$3" want size got
        read -r want size < <(pinned "$lock" "$name")
        [[ -f "$keys_dir/$name" && "$(digest "$keys_dir/$name")" == "$want" ]] && return
        echo "Downloading $name" >&2
        if ! retry sized_get "$get" "$name" "$size"; then
            echo "$name did not download at the $size bytes $lock pins" >&2
            exit 1
        fi
        got="$(digest "$temp_dir/$name")"
        if [[ "$got" != "$want" ]]; then
            echo "$name hashes to $got, $lock pins $want" >&2
            exit 1
        fi
        install -m 0644 "$temp_dir/$name" "$keys_dir/$name"
        rm -f "$temp_dir/$name"
    }
    for name in {{custom-ring-keys}}; do
        fetch ring_get "{{ring-keys-lock}}" "$name"
    done
    for name in {{spp-ring-keys}} ${RING_EXTRA_SPP_KEY:-}; do
        fetch spp_get "$spp_lock" "$name"
    done

# Name and digest of each key `fetch-custom-ring-keys` installs, the CI cache key hashes these lines.
custom-ring-key-pins:
    #!/usr/bin/env python3
    import json
    ring = json.load(open("{{ring-keys-lock}}"))["keys"]
    spp = json.load(open("{{spp-keys-lock}}"))["keys"]
    for name in sorted(ring):
        print(name, ring[name]["sha256"])
    for name in "{{spp-ring-keys}}".split():
        print(name, spp[name]["sha256"])

# Committed ceremony verifying keys must match the pinned proving keys.
check-custom-ring-keys: (_check-custom-ring-keys "")

# Committed test verifying keys must match the pinned proving keys.
check-custom-ring-test-keys: (_check-custom-ring-keys "--insecure-test-setup")

_check-custom-ring-keys flag="": fetch-custom-ring-keys build-prover-server
    #!/usr/bin/env bash
    set -euo pipefail
    export_dir="$(mktemp -d)"
    trap 'rm -rf "$export_dir"' EXIT
    flags=()
    if [[ -n "{{flag}}" ]]; then flags+=("{{flag}}"); fi
    for key in {{custom-ring-keys}}; do
        module="${key#custom_ring_}"
        module="${module%.key}_verifying_key.rs"
        relative="$(python3 -c 'import sys; from tools.ring_key_layout import verifier_relative_path; print(verifier_relative_path(sys.argv[1]))' "$module")"
        cp "program-libs/interface/src/verifying_keys/$relative" "$export_dir/committed-$module"
        rustfmt --config-path rustfmt.toml "$export_dir/committed-$module"
        target/prover-server export-vk --keys-file "{{spp-keys-dir}}/$key" --output "$export_dir/$key.vkbin" >/dev/null
        cargo run --locked -q --manifest-path zolana/Cargo.toml -p xtask -- bsb22-vk "$export_dir/$key.vkbin" "{{spp-keys-dir}}/$key" "$export_dir" "$module" ${flags[@]+"${flags[@]}"} >/dev/null
        rustfmt --config-path rustfmt.toml "$export_dir/$module"
        diff -u "$export_dir/committed-$module" "$export_dir/$module"
    done

# === Rings ===

# Create a ring directory from an operator manifest.
ring-new *args:
    cargo run --locked -q -p custom-ring-cli --features custom-ring-interface/insecure-test-setup -- new {{args}}

# Local validator and services for a ring, ring creation is permissionless.
ring-localnet: check-custom-ring-test-keys build-test-programs zolana::build-cli ensure-surfpool build-photon build-ring-tools
    #!/usr/bin/env bash
    set -euo pipefail
    eval "$(cd zolana && tools/ci/xtask.sh program-ids)"
    bin="zolana/target/debug/zolana"
    workdir="target/ring-localnet"
    rm -rf "$workdir"
    mkdir -p "$workdir"
    photon_bin="{{photon-bin}}"
    [[ "$photon_bin" = /* ]] || photon_bin="$PWD/$photon_bin"
    export ZOLANA_PHOTON_BIN="$photon_bin"
    export ZOLANA_PROVER_KEYS_DIR="{{spp-keys-dir}}"
    export SURFPOOL_BIN="${SURFPOOL_BIN:-$PWD/zolana/target/tools/surfpool}"
    # Surfpool gives empty slots synthetic hashes, only the fixture keeps ring blocks linked.
    export ZOLANA_RING_SURFPOOL_FIXTURE=1
    for port in {{localnet-rpc-port}} {{localnet-photon-port}} {{localnet-prover-port}} {{localnet-ring-indexer-port}}; do
      lsof -ti "tcp:$port" -sTCP:LISTEN 2>/dev/null | xargs kill -9 2>/dev/null || true
    done
    sleep 2
    accounts_dir="$workdir/accounts"
    (cd zolana && tools/ci/xtask.sh generate-account-snapshots \
      --deploy-dir target/deploy --accounts-dir "$PWD/../$accounts_dir")
    # SIMD-0500 is off, the ring deploys as SBPF v0 like on devnet.
    "$bin" dev start --skip-prover \
      --rpc-port {{localnet-rpc-port}} --photon-port {{localnet-photon-port}} \
      --account-dir "$accounts_dir" --limit-ledger-size 5000000 \
      --sbf-program "$SHIELDED_POOL_PROGRAM_ID" zolana/target/deploy/shielded_pool_program.so \
      --sbf-program "$USER_REGISTRY_PROGRAM_ID" zolana/target/deploy/spr_user_registry.so \
      {{ring-genesis-programs}} \
      -- --deactivate-feature B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g
    tools/start-ring-indexer.sh "$workdir/ring-indexer" {{localnet-rpc-url}} {{localnet-photon-url}} \
      {{localnet-ring-indexer-port}}
    # The ring prover reads the key registry through the ring indexer.
    "$bin" dev prover start --prover-port {{localnet-prover-port}} \
      --indexer-url {{localnet-ring-indexer-url}}
    echo
    echo "localnet ready"
    echo "  rpc       {{localnet-rpc-url}}"
    echo "  indexer   {{localnet-ring-indexer-url}}  (the ring indexer in front of photon {{localnet-photon-url}})"
    echo "  prover    {{localnet-prover-url}}"
    echo "  ring rpc  http://127.0.0.1:{{localnet-ring-rpc-port}}"
    echo "run 'just ring-localnet-kms' in a second terminal"
    echo "use 'just ring-localnet-custody single-ring' for a writable ring or 'just ring-localnet-custody derived' for 'just ring-rpc-derived'"

# Starts a ring localnet, a test mint, and a Ring RPC, then writes target/ring-localnet/demo.env.
demo-localnet:
    tools/demo-localnet.sh

# Stops the validator, photon, the ring indexer, the prover, a ring RPC and the local KMS a ring's `just pipeline` or `just demo-localnet` left.
ring-localnet-stop:
    lsof -ti "tcp:{{localnet-rpc-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill -9 2>/dev/null || true
    lsof -ti "tcp:{{localnet-photon-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill -9 2>/dev/null || true
    lsof -ti "tcp:{{localnet-ring-indexer-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill 2>/dev/null || true
    lsof -ti "tcp:{{localnet-prover-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill -9 2>/dev/null || true
    lsof -ti "tcp:{{localnet-ring-rpc-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill 2>/dev/null || true
    pkill -f 'localnet-kms\.mjs {{localnet-kms-port}}$' 2>/dev/null || true
    {{stop-localnet-backends}}

# Photon, the ring indexer and the prover against a cluster from its current slot, RING_INDEXER_START_SLOT moves the ring indexer start.
ring-devnet-services rpc_url: check-custom-ring-test-keys build-prover-server build-photon build-ring-tools
    #!/usr/bin/env bash
    set -euo pipefail
    workdir="target/ring-devnet"
    mkdir -p "$workdir"
    photon_bin="{{photon-bin}}"
    [[ "$photon_bin" = /* ]] || photon_bin="$PWD/$photon_bin"
    lsof -ti "tcp:{{localnet-photon-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill -9 2>/dev/null || true
    lsof -ti "tcp:{{localnet-prover-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill -9 2>/dev/null || true
    sleep 1
    nohup "$photon_bin" --rpc-url "{{rpc_url}}" --port {{localnet-photon-port}} --start-slot latest \
      > "$workdir/photon.log" 2>&1 &
    nohup target/prover-server start --keys-dir "{{spp-keys-dir}}" \
      --prover-address 0.0.0.0:{{localnet-prover-port}} --auto-download=true \
      ${ZOLANA_PROVER_REDIS_URL:+--redis-url "$ZOLANA_PROVER_REDIS_URL"} \
      > "$workdir/prover.log" 2>&1 &
    # A slow start must look different from a hang.
    wait_for() {
      printf 'waiting for %-7s %s ' "$1" "$2"
      for _ in $(seq 1 120); do
        if curl -sf --max-time 5 "$3" >/dev/null 2>&1; then
          echo " ready"
          return 0
        fi
        printf '.'
        sleep 1
      done
      echo " timed out"
      echo "$1 did not become ready, see $4" >&2
      return 1
    }
    wait_for photon "{{localnet-photon-url}}" "{{localnet-photon-url}}/readiness" "$workdir/photon.log"
    wait_for prover "{{localnet-prover-url}}" "{{localnet-prover-url}}/health" "$workdir/prover.log"
    tools/start-ring-indexer.sh "$workdir/ring-indexer" "{{rpc_url}}" {{localnet-photon-url}} \
      {{localnet-ring-indexer-port}} "${RING_INDEXER_START_SLOT:-latest}"
    echo "devnet services ready"
    echo "  indexer   {{localnet-ring-indexer-url}}  (ring indexer, log $workdir/ring-indexer/ring-indexer.log)"
    echo "  photon    {{localnet-photon-url}}  (indexing {{rpc_url}}, log $workdir/photon.log)"
    echo "  prover    {{localnet-prover-url}}  (log $workdir/prover.log)"

# Loopback prover for devnet that reads the hosted ring indexer.
ring-devnet-prover:
    tools/ring-devnet-prover.sh

# Stops photon, the ring indexer, the prover and a ring RPC started for devnet.
ring-devnet-services-stop:
    lsof -ti "tcp:{{localnet-photon-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill -9 2>/dev/null || true
    lsof -ti "tcp:{{localnet-ring-indexer-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill 2>/dev/null || true
    lsof -ti "tcp:{{localnet-prover-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill -9 2>/dev/null || true
    lsof -ti "tcp:{{localnet-ring-rpc-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill 2>/dev/null || true

# Stopping the local KMS discards its keys.
ring-localnet-kms:
    #!/usr/bin/env bash
    ulimit -c 0
    exec node tools/localnet-kms.mjs {{localnet-kms-port}}

# Use single-ring for zolana-ring localnet and derived for ring-rpc-derived.
ring-localnet-custody mode="derived" dir="target/ring-localnet/custody": build-ring-tools
    #!/usr/bin/env bash
    set -euo pipefail
    export RING_RPC_LOCALNET_KMS="{{localnet-kms-endpoint}}"
    export RING_RPC_DEPLOYMENT=localnet
    mode="{{mode}}"
    dir="{{dir}}"
    [[ "$mode" == single-ring || "$mode" == derived ]] || { echo "expected single-ring or derived" >&2; exit 1; }
    [[ ! -e "$dir" ]] || { echo "$dir exists, remove it to create new custody" >&2; exit 1; }
    genesis="$(solana genesis-hash --url {{localnet-rpc-url}})"
    custody=tools/localnet-custody.sh
    operator=
    if [[ "$mode" == derived ]]; then
        rpc_manifest="$("$custody" rpc "$genesis" derived null)"
    else
        program="$("$custody" signer)"
        upgrade="$("$custody" signer)"
        writer="$("$custody" signer)"
        ring="$(jq -er .address <<<"$program")"
        rpc_manifest="$("$custody" rpc "$genesis" "$ring" "$writer" records)"
        auditor="$(jq -ec .auditor <<<"$rpc_manifest")"
        operator="$("$custody" operator "$program" "$upgrade" "$writer" "$auditor" rpc-custody.json)"
    fi
    mkdir "$dir"
    echo "$rpc_manifest" >"$dir/rpc-custody.json"
    [[ -z "$operator" ]] || echo "$operator" >"$dir/operator.json"

# Foreground ring RPC in derived mode, one key per ring.
ring-rpc-derived dir="target/ring-localnet/custody": build-ring-tools
    target/debug/ring-rpc serve --port {{localnet-ring-rpc-port}} --custody "{{dir}}/rpc-custody.json" \
        --localnet-kms {{localnet-kms-endpoint}} --deployment localnet \
        --indexer-url {{localnet-ring-indexer-url}} --rpc-url {{localnet-rpc-url}}

# === Release and deploy ===

# Release the ring and storage programs, ring keys, ring-rpc and zolana-ring, `--upload --prerelease` publishes.
release tag *args: build-programs check-custom-ring-keys
    cargo run --locked -p ring-xtask -- create-release --tag {{tag}} {{args}}

# Pack both TS SDKs into dest and print the SHA-256 and length of each tarball.
pack-ts dest="target/pack":
    tools/pack-ts.sh {{dest}}

# Build one service image of tools/images.json and publish it by zolana's rules.
publish-image service *args:
    zolana/tools/publish-image.sh {{service}} {{args}}

# Manage the ECS test deployment.
rings-test command *args:
    tools/rings-test-deploy.sh {{command}} {{args}}

# ECS ring devnet stack, every resource named zolana-ring-devnet-*, `just ring-devnet up`.
ring-devnet command *args:
    tools/ring-devnet-deploy.sh {{command}} {{args}}

# Move the zolana pin, `just zolana-bump origin/main`.
zolana-bump rev:
    git -C zolana fetch origin
    git -C zolana checkout --detach {{rev}}
    git add zolana

# === TypeScript ===

# Ring TypeScript SDK formatting, linting, types, unit tests, and package build.
test-ts:
    npm run check:ts

# Ring TypeScript SDK flows against a fresh validator, Photon, ring indexer, ring prover and ring RPC.
test-ts-e2e *args: (_test-ts-live "test:ts:e2e" args)

_test-ts-live test-script *args: build-test-ring-program _spp-programs build-photon build-ring-tools build-prover-server zolana::build-cli ensure-surfpool fetch-custom-ring-keys
    #!/usr/bin/env bash
    set -euo pipefail
    # A command substitution that exits nonzero is no `set -e` trigger, so the
    # ids are captured first and each one the recipe reads is required.
    program_ids="$(cd zolana && tools/ci/xtask.sh program-ids)"
    eval "$program_ids"
    : "${SHIELDED_POOL_PROGRAM_ID:?xtask did not emit SHIELDED_POOL_PROGRAM_ID}"
    : "${USER_REGISTRY_PROGRAM_ID:?xtask did not emit USER_REGISTRY_PROGRAM_ID}"
    : "${DEFAULT_TREE_ADDRESS:?xtask did not emit DEFAULT_TREE_ADDRESS}"
    bin="zolana/target/debug/zolana"
    ring_cli="target/debug/zolana-ring"
    ring_rpc="target/debug/ring-rpc"
    workdir="target/ts-sdk-e2e"
    source tools/localnet-kms-start.sh
    cleanup() {
      local status=$?
      stop_localnet_kms
      if (( status != 0 )); then
        find "$workdir" test-ledger -name '*.log' ! -name prover-server.log -exec tail -n 200 {} + 2>/dev/null || true
      fi
      lsof -ti "tcp:{{localnet-rpc-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill -9 2>/dev/null || true
      lsof -ti "tcp:{{localnet-photon-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill -9 2>/dev/null || true
      lsof -ti "tcp:{{localnet-ring-indexer-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill 2>/dev/null || true
      lsof -ti "tcp:{{localnet-prover-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill -9 2>/dev/null || true
      lsof -ti "tcp:{{localnet-ring-rpc-port}}" -sTCP:LISTEN 2>/dev/null | xargs kill 2>/dev/null || true
    }
    trap cleanup EXIT
    rm -rf "$workdir"
    mkdir -p "$workdir/scope"
    export ZOLANA_CONFIG_DIR="$PWD/$workdir"
    # The ring controls suite jumps the surfpool clock only inside a scoped runtime.
    export ZOLANA_PROCESS_SCOPE_DIR="$PWD/$workdir/scope"
    export SURFPOOL_BIN="$PWD/zolana/target/tools/surfpool"
    photon_bin="{{photon-bin}}"
    [[ "$photon_bin" = /* ]] || photon_bin="$PWD/$photon_bin"
    export ZOLANA_PHOTON_BIN="$photon_bin"
    spp_so="${ZOLANA_SPP_PROGRAM_SO:-zolana/target/deploy/shielded_pool_program.so}"
    [[ "$spp_so" = /* ]] || spp_so="$PWD/$spp_so"
    registry_so="${ZOLANA_USER_REGISTRY_SO:-zolana/target/deploy/spr_user_registry.so}"
    [[ "$registry_so" = /* ]] || registry_so="$PWD/$registry_so"
    # Surfpool gives empty slots synthetic hashes, only the fixture keeps ring blocks linked across the jump.
    export ZOLANA_RING_SURFPOOL_FIXTURE=1
    export ZOLANA_PROVER_KEYS_DIR="{{spp-keys-dir}}"
    cleanup
    sleep 2

    # The canonical protocol accounts of the current local build, loaded at
    # validator boot, leave ring creation permissionless.
    accounts_dir="$workdir/accounts"
    mkdir -p "$workdir/spp-deploy"
    ln -sf "$spp_so" "$workdir/spp-deploy/shielded_pool_program.so"
    (cd zolana && tools/ci/xtask.sh generate-account-snapshots \
      --deploy-dir "$PWD/../$workdir/spp-deploy" --accounts-dir "$PWD/../$accounts_dir")

    ring_dir="$workdir/ring"
    ring_origin="http://localhost:3000"
    ring_rpc_url="http://127.0.0.1:{{localnet-ring-rpc-port}}"
    mkdir -p "$ring_dir"
    custody=tools/localnet-custody.sh
    start_localnet_kms "$workdir/kms-endpoint"
    export RING_RPC_DEPLOYMENT=localnet
    program="$("$custody" signer)"
    authority="$("$custody" signer)"
    writer="$("$custody" signer)"
    ring_authority="$(jq -er .address <<<"$authority")"
    ring_program_id="$(jq -er .address <<<"$program")"
    "$custody" operator "$program" "$authority" "$writer" null rpc-custody.json >"$ring_dir/operator.json"

    # The ring program is loaded upgradeable, only its upgrade authority may
    # create the ring config.
    "$bin" dev start --skip-prover \
      --rpc-port {{localnet-rpc-port}} \
      --photon-port {{localnet-photon-port}} --account-dir "$accounts_dir" \
      --sbf-program "$SHIELDED_POOL_PROGRAM_ID" "$spp_so" \
      --sbf-program "$USER_REGISTRY_PROGRAM_ID" "$registry_so" \
      {{ring-genesis-programs}} \
      --upgradeable-program "$ring_program_id" target/deploy/custom_ring_program.so \
      "$ring_authority"
    tools/start-ring-indexer.sh "$workdir/ring-indexer" {{localnet-rpc-url}} {{localnet-photon-url}} \
      {{localnet-ring-indexer-port}}
    # The ring prover reads the key registry through the ring indexer.
    "$bin" dev prover start --prover-port {{localnet-prover-port}} \
      --indexer-url {{localnet-ring-indexer-url}}
    "$bin" config set --rpc-url {{localnet-rpc-url}} \
      --indexer-url {{localnet-ring-indexer-url}} --prover-url {{localnet-prover-url}} >/dev/null
    # The ring CLI parses both targets even though this ring only acts on localnet.
    cat > "$ring_dir/ring.toml" <<TOML
    name = "ts-sdk-e2e-ring"
    program_id = "$ring_program_id"
    operator_manifest = "operator.json"
    target = "localnet"

    [localnet]
    rpc = "{{localnet-rpc-url}}"
    indexer = "{{localnet-ring-indexer-url}}"
    prover = "{{localnet-prover-url}}"
    ring_rpc = "$ring_rpc_url"

    [devnet]
    rpc = "{{localnet-rpc-url}}"
    indexer = "{{localnet-ring-indexer-url}}"
    prover = "{{localnet-prover-url}}"
    ring_rpc = "$ring_rpc_url"

    # The released rows, the TS suites enrol every party in allow themselves.
    [[policy.rules]]
    subject = "output-owner"
    require = "allow"

    [[policy.rules]]
    subject = "sender"
    require = "allow"

    [[policy.rules]]
    subject = "output-owner"
    forbid = "block"

    [[policy.rules]]
    subject = "sender"
    forbid = "frozen"
    TOML
    genesis="$(solana genesis-hash --url {{localnet-rpc-url}})"
    # Derived mode, the suites deploy their own rings and take each auditor key from the service.
    "$custody" rpc "$genesis" derived "$writer" relay >"$ring_dir/rpc-custody.json"
    enrollment_writer="$(jq -er .address <<<"$writer")"
    # The record writer pays every records write from the storage authority.
    # The anonymous suite pays one transfer through the relay.
    for role in storage_authority fee_payer enrollment_applier; do
      payee="$(jq -er --arg role "$role" '.[$role].address' "$ring_dir/rpc-custody.json")"
      solana airdrop 100 "$payee" --url {{localnet-rpc-url}} >/dev/null
    done
    # Ring RPC applies enrollments only for --enrollment-apply-ring, the suites deploy rings at these reserved keys.
    e2e_programs=()
    for _ in 1 2 3; do
      e2e_programs+=("$("$custody" signer)")
    done
    e2e_programs_json="$(printf '%s\n' "${e2e_programs[@]}" | jq -sc .)"
    e2e_rings="$(jq -er 'map(.address) | join(",")' <<<"$e2e_programs_json")"
    serve_ring_rpc() {
      local reader_grants="$1" port={{localnet-ring-rpc-port}}
      held() { lsof -t -i "tcp:$port" -s tcp:listen 2>/dev/null; }
      held | xargs kill 2>/dev/null || true
      for _ in $(seq 1 50); do
        held >/dev/null || break
        sleep 0.2
      done
      if held >/dev/null; then
        echo "port $port is still held" >&2
        exit 1
      fi
      nohup "$ring_rpc" serve --port "$port" \
        --indexer-url {{localnet-ring-indexer-url}} --rpc-url {{localnet-rpc-url}} \
        --custody "$ring_dir/rpc-custody.json" --localnet-kms "$RING_RPC_LOCALNET_KMS" \
        --allow-origin "$ring_origin" --webauthn-rp-id localhost \
        --store-url "sqlite://$PWD/$workdir/ring-rpc.sqlite?mode=rwc" \
        --prover-url {{localnet-prover-url}} --reader-grants "$reader_grants" \
        --enrollment-apply-ring "$e2e_rings" \
        --enrollment-budget-lamports 1000000000 \
        --relay-budget-lamports 1000000000 --relay-signer-budget-lamports 1000000000 \
        > "$workdir/ring-rpc-$reader_grants.log" 2>&1 &
      printf 'waiting for ring rpc %s ' "$ring_rpc_url"
      for _ in $(seq 1 60); do
        if curl -sf --max-time 5 "$ring_rpc_url/health" >/dev/null 2>&1; then
          echo " ready"
          return 0
        fi
        printf '.'
        sleep 1
      done
      echo " timed out"
      echo "the ring rpc did not answer, see $workdir/ring-rpc-$reader_grants.log" >&2
      exit 1
    }
    # `init` creates the ring's records through the record writer.
    serve_ring_rpc tree
    "$ring_cli" --config "$ring_dir/ring.toml" \
      init --auditor-pubkey-file "auditor.key.pub"
    # Reads are grant only, the ring authority included.
    "$ring_cli" --config "$ring_dir/ring.toml" \
      reader grant "$ring_authority"
    # The ring-status probe, otherwise exercised only against a hosted rpc.
    "$ring_cli" --config "$ring_dir/ring.toml" rpc-check
    # The suites' rings have no records registry to list a reader in.
    serve_ring_rpc database

    # The root and workspace npm runs each strip one `--`.
    ZOLANA_LOCALNET_URL="{{localnet-rpc-url}}" \
      ZOLANA_LOCALNET_RPC_PORT="{{localnet-rpc-port}}" \
      ZOLANA_INDEXER_URL="{{localnet-ring-indexer-url}}" \
      ZOLANA_PROVER_URL="{{localnet-prover-url}}" \
      ZOLANA_TREE="$DEFAULT_TREE_ADDRESS" \
      ZOLANA_CLI_BIN="$PWD/$bin" \
      RING_PROGRAM_ID="$ring_program_id" \
      RING_RPC_URL="$ring_rpc_url" \
      RING_E2E_PROGRAM_SIGNERS="$e2e_programs_json" \
      RING_ENROLLMENT_WRITER="$enrollment_writer" \
      RING_AUTHORITY_SIGNER="$authority" \
      RING_ORIGIN="$ring_origin" \
      RING_PROGRAM_SO="$PWD/target/deploy/custom_ring_program.so" \
      USER_REGISTRY_PROGRAM_SO="$registry_so" \
      npm run "{{test-script}}" {{ if args == "" { "" } else { "-- -- " + args } }}

# === Formatting and linting ===

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

clippy:
    cargo clippy --locked --workspace --all-targets --features custom-ring-interface/insecure-test-setup -- -D warnings -D clippy::match_bool

check-deps:
    cargo run --locked --quiet -p ring-xtask --features custom-ring-interface/insecure-test-setup -- check-deps

check-all: check-deps
    cargo check --locked --workspace --all-targets --features custom-ring-interface/insecure-test-setup
