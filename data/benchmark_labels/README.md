# Label sets of the benchmark

The two label sets under which the paper reports its benchmark results, for the 35 binaries of the evaluation: 14 stripped
ELF binaries (`elf_stripped`) and 11 PE binaries (`pe`) of the BSA2BSCA benchmark, and 10 non-stripped ELF builds of
benchmark programs that we built ourselves (`elf_nonstripped`).

- `gt_published.csv` (386 entries): the component lists published with the benchmark, as they are scored. For an
  `elf_nonstripped` binary, the published list is the list of the stripped build of the same program.
- `gt_reaudited.csv` (398 entries): the re-audited ground truth. It applies one criterion to every entry: the code of the
  component is in the binary, at least in part. Partial and modified reuse count, and each build is judged on its own. A
  piece of code counts for the project in which it originated and not for a later fork or a project that bundles it. The
  audit removes 22 published entries and adds 34.
- `gt_changes.csv`: the removed and added entries with their evidence (42 program-component pairs for the 56 entries;
  the content of the appendix of the paper).

Both label sets leave out the entries of the compiler and the C library (`gcc`, `glibc`) and three entries that name the
program itself (`yuzu-mainline`, `citra`, `iw4x-client`).

Columns of `gt_published.csv` and `gt_reaudited.csv`:

- `binary`: file name of the binary (for `elf_nonstripped`, the name of the program).
- `set`: `elf_stripped`, `pe` or `elf_nonstripped`.
- `component`: the last two parts of the address of the entry, in lower case and without a final `.git` (owner and
  repository for a GitHub address).
- `name`, `url`: name and repository of the component as the label set gives them.
- `removed_by_reaudit` (published list): `yes` when the re-audited ground truth leaves the entry out.
- `added_by_reaudit` (re-audited list): `yes` when the re-audit added the entry.
- `bincent`: `TP` when a report of BinCENT matches the entry in the evaluation of the paper, `FN` otherwise. The
  README of `data/evaluation_reports/` gives the matching rule.

One component is listed twice for `pagespeed_automatic_test.strip` in the re-audited list. The published list names
gflags by a mirror address whose repository name is `src` (`gflags/src`), which no report matches, and the re-audit
adds the upstream repository (`gflags/gflags`). Both entries are kept, as the paper counts them.

Columns of `gt_changes.csv`:

- `program`: the program of the entry. The binary is `program` with the suffix `.strip` for a stripped ELF build and
  `program` itself for a PE binary or a non-stripped build.
- `component`: the name of the component as the paper shows it.
- `label_name`: the `name` of the entry in the two label files, in lower case. With the binary it identifies the rows
  that `removed_by_reaudit` or `added_by_reaudit` marks.
- `builds`: `S` = stripped build of the benchmark, `N` = our non-stripped build.
- `change`: `removed` or `added`; `reason`: the category of a removal.
- `evidence`: what was found in the binary.
