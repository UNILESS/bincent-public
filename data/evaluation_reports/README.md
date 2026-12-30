# Reports of BinCENT in the evaluation of the paper

Reports of the configuration that the paper evaluates, with the verdicts under which the paper counts them. The label
sets are in `data/benchmark_labels/`.

## Benchmark (35 binaries)

- `benchmark_reports.csv` (323 reports): every repository that BinCENT reports for a binary.
  - `channel`: the evidence of the report (`content`: matched function names and strings, `path`: the path channel,
    `name`: the name channel).
  - `false_report_reaudited`, `false_report_published`: `yes` when the report is a false positive under the label set.
    A report that is not false matches an entry of the label set; six reports match an entry that another report of the
    same binary already matches, and such an entry counts once.
- Matching rule: a report matches an entry when both name the same owner and repository, or when the repository name
  of the report equals the repository name or the `name` of the entry. The second comparison ignores the owner, upper
  and lower case, `-`, `_` and a final `.git`. A report that matches no entry is a false positive, and an entry that no
  report matches is a false negative.
- `benchmark_per_binary.csv`: the number of reports and the TP, FP and FN counts of each binary under both label sets.
  The totals are 290 / 27 / 108 under the re-audited ground truth and 256 / 61 / 130 under the published lists.

`set` is `elf_stripped`, `pe` or `elf_nonstripped`, as in `data/benchmark_labels/`.

## Router firmware (six images, 1,890 ELF files)

- `firmware_pairs.csv` (249 pairs): every (image, repository) pair that BinCENT reports. A pair is the unit of the
  evaluation, because static linking repeats the same code in many files of one image. The file does not list the
  ELF files in which a pair was found.
  - `image`: `openwrt_24` (OpenWrt 24.10), `tplink_archer_c7` (TP-Link Archer C7 v5), `linksys_wrt1900acs`
    (Linksys WRT1900ACS), `netgear_r7000` (Netgear R7000), `ddwrt_r7000` (DD-WRT R7000), `turris_omnia` (Turris Omnia).
  - `evidence`: `name channel only` when only the name channel reports the pair, `content or path` otherwise.
  - `name_evidence_scorer`, `corrected_scorer`, `unified_criterion`: the label of the pair (`correct` or `wrong`) under
    the three label sets of the paper. Under the unified criterion, which is the criterion of the re-audited ground
    truth, a pair is correct when code that originates from the reported project is in a binary of the image; 201 of the
    249 pairs are correct (180 under the name-evidence scorer and 192 under the corrected scorer).
