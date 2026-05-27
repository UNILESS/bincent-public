#!/usr/bin/env bash
#
# Build the bincent-public Docker image with the centrised_db baked in.
#
# Strategy: copy the artifact tree and hard-link the DB into a temporary
# build context (same-filesystem hard-links are instant and use no extra
# space), then run `docker build` there. The temp context is removed when
# the script exits.
#
# Usage:
#   ./build_docker.sh                                 # default DB path, default tag
#   ./build_docker.sh --db /path/to/centrised_db      # custom DB
#   ./build_docker.sh --tag myorg/bincent-public:1.0  # custom image tag
#
# Env override (alternative to flags):
#   BINCENT_DB_SRC=/path/to/centrised_db ./build_docker.sh
#   IMAGE_TAG=myorg/bincent-public:1.0 ./build_docker.sh
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
DB_SRC="${BINCENT_DB_SRC:-$(cd "$HERE/.." && pwd)/experiments/centrised_db}"
IMAGE_TAG="${IMAGE_TAG:-bincent-public:latest}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --db)  DB_SRC="$2"; shift 2 ;;
        --tag) IMAGE_TAG="$2"; shift 2 ;;
        -h|--help)
            grep -E '^# ' "$0" | sed 's/^# //; s/^#//'; exit 0 ;;
        *) echo "Unknown flag: $1" >&2; exit 1 ;;
    esac
done

if [[ ! -d "$DB_SRC" ]]; then
    echo "[!] centrised_db not found: $DB_SRC" >&2
    echo "    Pass --db /path/to/centrised_db or set BINCENT_DB_SRC." >&2
    exit 1
fi

# The temp context must sit on the same filesystem as the DB so we can
# hard-link instead of copying ~14 GB of pickles and signatures.
DB_FS="$(stat -c %m "$DB_SRC")"
HERE_FS="$(stat -c %m "$HERE")"
if [[ "$DB_FS" != "$HERE_FS" ]]; then
    echo "[!] $DB_SRC ($DB_FS) and $HERE ($HERE_FS) live on different filesystems." >&2
    echo "    Hard-linking won't work; either move one of them or copy the DB by hand." >&2
    exit 1
fi

CONTEXT="$(mktemp -d -p "$HERE" .docker-build-XXXX)"
trap 'rm -rf "$CONTEXT"' EXIT

echo "==> staging build context at $CONTEXT"
cp -a "$HERE/Dockerfile"      "$CONTEXT/"
cp -a "$HERE/.dockerignore"   "$CONTEXT/"
cp -a "$HERE/requirements.txt" "$CONTEXT/"
cp -a "$HERE/README.md"       "$CONTEXT/"
cp -a "$HERE/LICENSE"         "$CONTEXT/"
cp -a "$HERE/bincent"         "$CONTEXT/"
cp -a "$HERE/config"          "$CONTEXT/"
cp -a "$HERE/examples"        "$CONTEXT/"

# data/README.md travels with the rest; the DB is hard-linked in below.
mkdir -p "$CONTEXT/data"
cp -a "$HERE/data/README.md" "$CONTEXT/data/" 2>/dev/null || true

echo "==> hard-linking runtime DB subset $DB_SRC -> $CONTEXT/data/centrised_db"
# Detection only loads a fraction of the build-time DB. Skip:
#   * full initialSigs/  (97 GB) — only the canonical repos' sigs are needed
#                        (the canonical filter checks containment against them)
#   * logs/              (build logs, not used at runtime)
#   * meta/*             intermediate caches (componentDB_cache, token_to_id, etc.)
mkdir -p "$CONTEXT/data/centrised_db/meta"

for sub in componentDB funcDate verIDX excluded_repos; do
    if [[ ! -d "$DB_SRC/$sub" ]]; then
        echo "[!] missing $DB_SRC/$sub" >&2
        exit 1
    fi
    cp -al "$DB_SRC/$sub" "$CONTEXT/data/centrised_db/$sub"
done

# initialSigs for the canonical repos only: the P3 canonical filter loads
# initialSigs/<repo>_sig.json for each entry in config/canonical_library_repos.txt
# to suppress bundled-library false positives (e.g. x264 inside FFmpeg). Without
# these the filter is a no-op and admits such false positives.
mkdir -p "$CONTEXT/data/centrised_db/initialSigs"
if [[ -d "$DB_SRC/initialSigs" ]]; then
    while read -r repo; do
        repo="${repo%%#*}"; repo="$(echo "$repo" | xargs)"
        [[ -z "$repo" ]] && continue
        [[ -e "$DB_SRC/initialSigs/${repo}_sig.json" ]] \
            && cp -al "$DB_SRC/initialSigs/${repo}_sig.json" "$CONTEXT/data/centrised_db/initialSigs/${repo}_sig.json"
    done < "$HERE/config/canonical_library_repos.txt"
fi

# Minimal meta the unified detection path actually loads:
#   pre_purge_token_df      primary token DF for weighting/enrichment
#   initial_token_to_repos  candidate inverted index (preferred over token_to_repos)
#   repo_source_dirs        __FILE__ path-recovery map
#   repo_string_tokens      string-only enrichment for stripped binaries
#   fork_graph              fork containment for P3
# Omitted (not needed for unified detection): hash_to_string (12 GB; readable
#   names only), token_df / token_to_repos (fallbacks), uniqueFuncs* (DF fallback).
META_NEEDED=(
    pre_purge_token_df.pkl
    initial_token_to_repos.pkl
    repo_source_dirs.pkl
    repo_string_tokens.pkl
    fork_graph.json
)
for f in "${META_NEEDED[@]}"; do
    if [[ -e "$DB_SRC/meta/$f" ]]; then
        cp -al "$DB_SRC/meta/$f" "$CONTEXT/data/centrised_db/meta/$f"
    else
        echo "[!] missing $DB_SRC/meta/$f" >&2
        exit 1
    fi
done

CONTEXT_SIZE=$(du -sh "$CONTEXT/data/centrised_db" | cut -f1)
echo "    runtime DB subset size: $CONTEXT_SIZE"

# Make sure the daemon's data directory has room for context + final image.
DOCKER_ROOT=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || echo /var/lib/docker)
DOCKER_AVAIL_GB=$(df -BG --output=avail "$DOCKER_ROOT" 2>/dev/null | tail -1 | tr -dc '0-9')
if [[ -n "$DOCKER_AVAIL_GB" ]] && (( DOCKER_AVAIL_GB < 30 )); then
    echo "[!] $DOCKER_ROOT has only ${DOCKER_AVAIL_GB}G free." >&2
    echo "    Need ~30 GB headroom (context + image layer)." >&2
    echo "    Run 'docker builder prune -f' / 'docker container prune -f' to free space." >&2
    exit 1
fi

echo "==> docker build -t $IMAGE_TAG ."
cd "$CONTEXT"
docker build -t "$IMAGE_TAG" .

echo
echo "Built $IMAGE_TAG"
docker image inspect "$IMAGE_TAG" --format 'Image size: {{.Size}} bytes' \
    | awk '{ printf "%s (%.1f GiB)\n", $0, $3/1073741824 }'
echo
echo "Try it:"
echo "    docker run --rm -v \"\$(pwd):/work\" $IMAGE_TAG bincent.detect /work/<binary> --output /work/result.json"
