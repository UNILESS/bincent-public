# BinCENT (public artifact)

Detection-only public artifact for **BinCENT**, a binary OSS component
detector. This drop ships the inference code; the prepared `centrised_db`
data set is distributed separately (see `data/README.md`).

```
bincent-public/
├── bincent/                    # python package — detection
│   ├── detect.py               # detector (`python3 -m bincent.detect`)
│   └── verify.py               # internal P3 stage (enrichment / fork / containment)
├── config/                     # canonical-repo and common-token lists
├── data/README.md              # centrised_db layout (DB lives inside the Docker image)
├── data/benchmark_labels/      # published and re-audited labels of the benchmark
├── data/provenance_probe/      # the 993 sampled binaries behind the provenance figure
├── data/evaluation_reports/    # reports of BinCENT on the benchmark and the firmware images
├── examples/                   # 3 EuroS&P benchmark binaries + run_demo.sh
├── requirements.txt
└── LICENSE
```

## 1. Quickstart

The recommended path is the published Docker image — DB and code are baked in
together for one-shot reproducibility:

```bash
docker pull uniless/bincent-public:latest
docker run --rm -v "$(pwd):/work" uniless/bincent-public:latest \
    bincent.detect /work/<binary> --output /work/result.json
```

Build the image yourself with `./build_docker.sh` — see `data/README.md`.

If you have your own copy of the DB and prefer to run detection natively:

```bash
pip install -r requirements.txt
export BINCENT_DB=/path/to/centrised_db
./examples/run_demo.sh                            # 3 bundled benchmark binaries
```

`run_demo.sh` runs detection on the three EuroS&P benchmark binaries
shipped under `examples/targetBin/`:

| File | Type | Size | Notes |
|------|------|-----:|-------|
| `controlblock.strip` | stripped ELF | ~700 KB | small / fast smoke test |
| `dosbox_core_libretro.so.strip` | stripped ELF .so | ~9 MB | shared-object handling |
| `TortoiseGitMerge.exe` | PE | ~6 MB | Windows binary path |

Pass binaries explicitly to override: `./examples/run_demo.sh path/to/your.bin ...`.

## 2. Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Tested on **Python 3.10** with `lief==0.17.1` and `tqdm>=4.60`. Other LIEF
versions parse ELF strings and symbols slightly differently, which can shift
detection scores; please use the pinned version when reproducing the paper.

## 3. Get the centrised_db

The detector requires a prepared signature database. The public release ships
the DB **only inside the Docker image** (`uniless/bincent-public:latest`), so
the recommended path is `docker pull` + `docker run`.

If you need to run detection natively, point `BINCENT_DB` at your own copy
of the DB tree:

```bash
export BINCENT_DB=/path/to/centrised_db
```

The default value (when unset) is `<artifact-root>/data/centrised_db`, so if
you place the DB at that path you can skip the export. See `data/README.md`
for the expected directory layout.

## 4. Run detection

```bash
python3 -m bincent.detect <binary-or-features.json> \
    --output /tmp/result.json \
    [--top-n 50] [--min-similarity 0.0]
```

Inputs:

* an ELF/PE binary (LIEF parses it directly), or
* a `<binary>_features.json` produced by an earlier run.

Output: a JSON detection report with ranked candidates, per-candidate matched
tokens, and bundler/fork annotations.

Useful flags (pass `--help` for the full list):

* `--top-n N` — keep top-N candidates after filtering (default 50)
* `--min-similarity X` — score floor (default 0.0; quality filter dominates)
* `--no-verify` — skip the verification pass (raw retrieval only)

Environment variables:

* `BINCENT_DB` — path to `centrised_db` (default `data/centrised_db`)
* `BINCENT_CONFIG` — path to the `config/` directory
* `BINCENT_RESULTS` — output directory for cached intermediate artefacts
  (default `./results`)
* `BINCENT_ABLATION_FR_OFF=1` — read `initialSigs/` instead of
  `componentDB/` (the FR-off ablation path; requires the optional
  `initialSigs/` subtree, not bundled in the public Docker image)

## 5. Expected output

Running detection on the bundled binaries against the published
centrised_db should reproduce the following output (two of the three
binaries are shown). The `TP` count and the `Precision` line are the
detector's own tally of the candidates it accepted and rejected; they are not
a comparison with the benchmark labels. For the labels and the scored reports,
see section 7.

```text
$ docker run --rm -v "$(pwd)/examples/targetBin:/work" uniless/bincent-public:latest \
      bincent.detect /work/controlblock.strip --output /work/controlblock.json

Detected Components (4 TP):
  Rank   Component                          Matched  Enrich
  1      petrockblog@@ControlBlockService2  30       1.14
  2      open-source-parsers@@jsoncpp       32       7.31
  3      piface@@libmcp23s17                10       158.54
  4      fmtlib@@fmt                        10       1.13
Precision: 4/4 = 100.0%
```

```text
$ docker run --rm -v "$(pwd)/examples/targetBin:/work" uniless/bincent-public:latest \
      bincent.detect /work/TortoiseGitMerge.exe --output /work/tgm.json

Detected Components (5 TP):
  Rank   Component                  Matched  Enrich
  1      libgit2@@libgit2           108      3.76
  2      TortoiseGit@@TortoiseGit   353      3.87
  3      apache@@apr                 67      4.37
  4      google@@re2                 16      7.84
  5      ppescher@@resizablelib       3      0.00
Precision: 5/5 = 100.0%
Timing: detect=92s
```

These numbers are bit-identical given the pinned `lief==0.17.1` and the
published `uniless/bincent-public:latest` image digest.

## 6. Directory layout (recap)

| Path | Contents |
|------|----------|
| `bincent/detect.py`  | detection entry point (retrieval, scoring, P3 identification) |
| `bincent/verify.py`  | internal P3 stage (enrichment / fork / containment) |
| `config/`            | canonical-repo and common-token tables |
| `data/centrised_db/` | externally distributed signature DB |
| `data/benchmark_labels/` | published and re-audited labels of the 35 benchmark binaries, with the changed entries and their evidence |
| `data/provenance_probe/` | list of the 993 sampled binaries behind the provenance figure |
| `data/evaluation_reports/` | reports of BinCENT in the evaluation of the paper (benchmark and firmware), with their verdicts |
| `examples/`          | bundled binaries + `run_demo.sh` |

## 7. Data of the evaluation

`data/benchmark_labels/` holds the two label sets of the benchmark. `data/evaluation_reports/` holds the repositories that
BinCENT reports for each benchmark binary with their verdicts and, for the firmware images, the reported
(image, repository) pairs with their labels. Each folder has a README that describes its files. These reports come
from the configuration evaluated in the revised paper. The detector in `bincent/` and the Docker image are the
version of the original submission, so running them does not reproduce these reports exactly.
