# BinCENT centrised_db — data layout

The `bincent` detector reads a pre-built **centrised_db** rooted at
`$BINCENT_DB` (default: `<artifact-root>/data/centrised_db`). The build
pipeline is **not** included in this artifact.

For the public release we ship the DB **only inside the Docker image**
(see top-level `README.md` and `../build_docker.sh`); this directory holds
just the layout reference. If you need to run detection natively (without
Docker), point `BINCENT_DB` at your own copy of the DB tree.

## Expected layout

```
centrised_db/
├── componentDB/             # per-repo signatures (*_sig.json)                 ~1.8 GB
├── meta/
│   ├── pre_purge_token_df.pkl       # token DF for weighting + enrichment      ~1.6 GB
│   ├── initial_token_to_repos.pkl   # candidate inverted index                 ~2.0 GB
│   ├── repo_source_dirs.pkl         # __FILE__ path-recovery map               ~2.4 MB
│   ├── repo_string_tokens.pkl       # string-only enrichment (stripped)        ~1.1 GB
│   └── fork_graph.json              # fork containment (P3)                    ~1.7 MB
├── initialSigs/             # pre-purge sigs for the ~18 canonical repos only   ~865 MB
│                            #   (P3 canonical filter checks containment vs these)
├── funcDate/                # per-token first-seen dates (version id)          ~4.5 GB
├── verIDX/                  # per-repo version index                            ~17 MB
└── excluded_repos/          # build-time exclusion set                          ~87 MB
```

Total runtime footprint: ~12 GB (this is exactly what the Docker image bakes).
The full build-time DB is ~1.3 TB; only the runtime subset above is needed for
detection. `hash_to_string.pkl` (readable token names) and the DF fallbacks
(`token_df`, `token_to_repos`, `uniqueFuncs*`) are intentionally omitted: the
unified detection path does not load them.

Candidate exclusion is baked into this DB: non-component repositories are absent
from `componentDB/` while `meta/pre_purge_token_df.pkl` is preserved over the
full corpus, so enrichment is unchanged and the benchmark reproduces exactly.
Only repositories absent from the published detected set are removed, so no true
positive is affected. `initialSigs/` is trimmed to the canonical repos the P3
filter needs (full `initialSigs/` is the ~97 GB FR-off ablation tree, not shipped).

The detector also needs the NLTK English-word corpus (used by anchor recovery to
reject common-word matches); the Docker image downloads it at build time. For a
native run, `python -m nltk.downloader words wordnet omw-1.4`.

## Distribution: Docker image (one-shot run)

A pre-built image bundling detector + centrised_db is published on Docker Hub.

```bash
# pull
docker pull uniless/bincent-public:latest

# detect on a local binary; mount the host directory at /work
docker run --rm -v "$(pwd):/work" uniless/bincent-public:latest \
    bincent.detect /work/<binary> --output /work/result.json

# verify
docker run --rm -v "$(pwd):/work" uniless/bincent-public:latest \
    bincent.verify /work/result.json --binary /work/<binary>
```

The image sets these env vars internally so no configuration is required:

| Var | Value |
|-----|-------|
| `BINCENT_DB` | `/opt/bincent/data/centrised_db` |
| `BINCENT_CONFIG` | `/opt/bincent/config` |
| `BINCENT_RESULTS` | `/work/results` |

### Building the image yourself

The repo ships `bincent-public/Dockerfile` plus a helper script that hard-links
the (large) DB into a temporary build context — no extra copy:

```bash
cd bincent-public/
./build_docker.sh                                 # uses ../experiments/centrised_db
./build_docker.sh --db /custom/path --tag bincent-public:1.0
docker push myorg/bincent-public:1.0              # if pushing to a registry
```

Hard-linking requires the DB and the `bincent-public/` tree to live on the
same filesystem; the script aborts with a clear error otherwise.

## Native sanity check (only if you have your own DB tree)

After pointing `BINCENT_DB` at a DB directory, this command should print
non-zero counts:

```bash
python3 -c "
import os, json
db = os.environ['BINCENT_DB']
n_sigs = sum(1 for f in os.listdir(os.path.join(db, 'componentDB')) if f.endswith('_sig.json'))
print(f'componentDB signatures: {n_sigs}')
print('fork_graph entries:', len(json.load(open(os.path.join(db, 'meta', 'fork_graph.json')))))
"
```

Expected: ~1,700 signatures in the distributed DB (non-component repos removed;
the full build-time DB has ~2,145) and a few thousand fork-graph entries.
