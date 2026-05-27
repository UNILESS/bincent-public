#!/usr/bin/env python3
"""
BinCENT Verification Stage

Take retrieval results and verify each candidate.

Verification methods:
  1. Version Identification (funcDate sliding window, Centris-style)
     - estimate the detected version date range from the funcDate distribution of matched tokens
     - peak_ratio = maximum concentration ratio within the sliding window
  2. Coverage Filter
     - matched / component_total < MIN_COVERAGE -> possible FP
  3. Cross-candidate Date Containment (bundler FP detection)
     - if a lower-ranked candidate B date range is contained in higher-ranked A date range and
       A.score >> B.score, suspect B as a bundler FP

Usage:
    python3 -m bincent.verify <detection_result.json> [options]

Example:
    python3 -m bincent.verify \\
        results/arangodb-server_centrised_detection/arangodb-server_centrised_detection.json
"""

import json
import math
import os
import re
import sys
import hashlib
import pickle
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from pathlib import Path

# ──────────────────────────────────────────────
# Paths
# ──────────────────────────────────────────────
_PKG_DIR = os.path.dirname(os.path.abspath(__file__))
_ARTIFACT_ROOT = os.path.dirname(_PKG_DIR)
CENTRIS_DB_DIR = os.environ.get(
    "BINCENT_DB", os.path.join(_ARTIFACT_ROOT, "data", "centrised_db")
)
COMPONENT_DB_DIR = os.path.join(CENTRIS_DB_DIR, "componentDB")
FUNC_DATE_DIR = os.path.join(CENTRIS_DB_DIR, "funcDate")
VER_IDX_DIR = os.path.join(CENTRIS_DB_DIR, "verIDX")
META_DIR = os.path.join(CENTRIS_DB_DIR, "meta")
FORK_GRAPH_PATH = os.path.join(META_DIR, "fork_graph.json")

# ──────────────────────────────────────────────
# Thresholds
# ──────────────────────────────────────────────
MIN_MATCHED = 30              # minimum matched token count (absolute floor)
WINDOW_DAYS = 365             # sliding window size (days)
MIN_PEAK_RATIO = 0.25         # minimum date concentration (>= 25% within one window)
BUNDLER_SCORE_RATIO = 0.2     # B is much weaker if <= A.score * ratio
BUNDLER_DATE_CONTAIN_THRESH = 0.75  # when >= 75% of B dates fall within A date range
FORK_MIN_CONTAINMENT = 0.5   # fork-FP candidate if containment >= this in a fork pair
FORK_MIN_REVERSE_CONTAINMENT = 0.01  # minimum reverse containment (allows forks with large size gaps)
FORK_MIN_ASYMMETRY = 0.1    # minimum containment asymmetry (symmetric => mutual dependency, not a fork)
MAX_QUALITY_DF = 10          # tokens with pre-purge DF >= this are treated as "generic"
N_REPOS_INITIAL = 2172       # number of repos used when building pre_purge_token_df.pkl
MIN_QUALITY_RATIO = 0.0      # minimum quality_ratio threshold (0 = disabled)

PRE_PURGE_DF_PATH = os.path.join(META_DIR, "pre_purge_token_df.pkl")


# ──────────────────────────────────────────────
# Token hashing (same as the detector)
# ──────────────────────────────────────────────
MIN_TOKEN_LENGTH = 8
COMMON_TOKEN_PATTERNS = [
    r'^memset$', r'^memcpy$', r'^memmove$', r'^memcmp$', r'^memchr$',
    r'^strlen$', r'^strcpy$', r'^strncpy$', r'^strcmp$', r'^strncmp$',
    r'^malloc$', r'^free$', r'^calloc$', r'^realloc$',
    r'^printf$', r'^fprintf$', r'^sprintf$', r'^snprintf$',
    r'^getenv$', r'^setenv$', r'^open$', r'^close$', r'^read$', r'^write$',
    r'^strtoull$', r'^strtol$', r'^strtoul$',
    r'^__[a-z_]+$', r'^_[a-z]+_[a-z_]+$',
]
_common_regex = re.compile("|".join(f"({p})" for p in COMMON_TOKEN_PATTERNS))


def normalize_token(token: str) -> str:
    if not token or not isinstance(token, str):
        return ""
    token = re.sub(r'\.(cold|part\.\d+|constprop\.\d+|lto_priv\.\d+)(\.cold)?$', '', token)
    token = token.lower().strip()
    token = re.sub(r'[^\w\-_]', '', token)
    return token


def hash_feature(normalized_str: str) -> str:
    if not normalized_str or not isinstance(normalized_str, str):
        return ""
    return hashlib.sha256(normalized_str.encode("utf-8")).hexdigest()[:16]


def is_common_token(token: str) -> bool:
    if not token or len(token) < MIN_TOKEN_LENGTH:
        return True
    return bool(_common_regex.match(token))


def features_to_query_tokens(features: dict) -> set:
    """features.json -> query token hash set (same as the detector)"""
    tokens = set()
    for key in ('functions', 'strings'):
        raw = features.get(key, [])
        items = raw.keys() if isinstance(raw, dict) else raw
        for t in items:
            n = normalize_token(t)
            if n and not is_common_token(n):
                tokens.add(hash_feature(n))
    return tokens


# ──────────────────────────────────────────────
# Data loaders (cached)
# ──────────────────────────────────────────────
_sig_cache: dict[str, set] = {}
_funcdate_cache: dict[str, dict] = {}
_veridx_cache: dict[str, list] = {}
_pre_purge_df: dict[str, int] | None = None


def load_pre_purge_df() -> dict:
    """Load the pre-purge token DF (from initialSigs: how many repos each token appears in)."""
    global _pre_purge_df
    if _pre_purge_df is not None:
        return _pre_purge_df
    if os.path.exists(PRE_PURGE_DF_PATH):
        with open(PRE_PURGE_DF_PATH, "rb") as f:
            _pre_purge_df = pickle.load(f)
        print(f"  Loaded pre-purge DF: {len(_pre_purge_df):,} tokens")
    else:
        print(f"  Warning: {PRE_PURGE_DF_PATH} not found, quality filtering disabled")
        _pre_purge_df = {}
    return _pre_purge_df


def load_sig(repo: str) -> set:
    """Load signature tokens from componentDB (post-purge)."""
    if repo not in _sig_cache:
        path = os.path.join(COMPONENT_DB_DIR, f"{repo}_sig.json")
        if not os.path.exists(path):
            _sig_cache[repo] = set()
        else:
            sig = json.load(open(path))
            _sig_cache[repo] = {item["hash"] for item in sig}
    return _sig_cache[repo]


def load_funcdate(repo: str) -> dict:
    """hash → date string (YYYY-MM-DD)"""
    if repo not in _funcdate_cache:
        path = os.path.join(FUNC_DATE_DIR, f"{repo}_funcdate.tsv")
        d = {}
        if os.path.exists(path):
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    parts = line.split('\t')
                    if len(parts) == 2:
                        d[parts[0]] = parts[1]
        _funcdate_cache[repo] = d
    return _funcdate_cache[repo]


def load_veridx(repo: str) -> list:
    """[{"ver": "x.y.z", "idx": "0"}, ...]"""
    if repo not in _veridx_cache:
        path = os.path.join(VER_IDX_DIR, f"{repo}_idx.json")
        if os.path.exists(path):
            _veridx_cache[repo] = json.load(open(path))
        else:
            _veridx_cache[repo] = []
    return _veridx_cache[repo]


# ──────────────────────────────────────────────
# Version Identification (Centris-style, funcDate-based)
# ──────────────────────────────────────────────
def parse_date(s: str):
    try:
        return datetime.strptime(s, "%Y-%m-%d")
    except Exception:
        return None


def sliding_window_peak(dates: list, window_days: int = WINDOW_DAYS) -> dict:
    """
    Find the densest interval in a list of dates via a sliding window.
    Returns:
        {
            'peak_count': N,          # max number of dates within the window
            'peak_ratio': float,      # peak_count / total
            'peak_start': str,        # window start date (YYYY-MM-DD)
            'peak_end': str,          # window end date
            'date_min': str,          # start of the full date range
            'date_max': str,          # end of the full date range
            'date_range_days': int,   # full date range (days)
        }
    """
    if not dates:
        return {'peak_count': 0, 'peak_ratio': 0.0, 'peak_start': None,
                'peak_end': None, 'date_min': None, 'date_max': None, 'date_range_days': 0}

    parsed = sorted(d for d in (parse_date(s) for s in dates) if d is not None)
    if not parsed:
        return {'peak_count': 0, 'peak_ratio': 0.0, 'peak_start': None,
                'peak_end': None, 'date_min': None, 'date_max': None, 'date_range_days': 0}

    total = len(parsed)
    window = timedelta(days=window_days)

    # Two-pointer sliding window
    best_count = 0
    best_start = parsed[0]
    best_end = parsed[0]
    left = 0
    for right in range(total):
        while parsed[right] - parsed[left] > window:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count = count
            best_start = parsed[left]
            best_end = parsed[right]

    date_range = (parsed[-1] - parsed[0]).days

    return {
        'peak_count': best_count,
        'peak_ratio': best_count / total,
        'peak_start': best_start.strftime("%Y-%m-%d"),
        'peak_end': best_end.strftime("%Y-%m-%d"),
        'date_min': parsed[0].strftime("%Y-%m-%d"),
        'date_max': parsed[-1].strftime("%Y-%m-%d"),
        'date_range_days': date_range,
    }


def find_version_for_date(veridx: list, date_str: str) -> str:
    """Find the version tag closest to the funcDate (lexicographic, best-effort)."""
    if not veridx:
        return "unknown"
    # verIDX is a lexicographically sorted tag list -- no date info
    # simply return the last tag (placeholder)
    return veridx[-1]['ver'] if veridx else "unknown"


# ──────────────────────────────────────────────
# Cross-candidate bundler detection
# ──────────────────────────────────────────────
def date_containment_ratio(
    dates_b: list, date_min_a: str, date_max_a: str, margin_days: int = 90
) -> float:
    """
    Return the fraction of B dates contained in A date range
    [date_min_a - margin, date_max_a + margin].
    """
    if not dates_b or not date_min_a or not date_max_a:
        return 0.0
    a_start = parse_date(date_min_a) - timedelta(days=margin_days)
    a_end = parse_date(date_max_a) + timedelta(days=margin_days)
    if a_start is None or a_end is None:
        return 0.0
    count = 0
    for s in dates_b:
        d = parse_date(s)
        if d and a_start <= d <= a_end:
            count += 1
    return count / len(dates_b)


# ──────────────────────────────────────────────
# Fork detection (fork_graph.json-based)
# ──────────────────────────────────────────────
_fork_graph_cache = None


def load_fork_graph() -> dict:
    """
    Load per-repo-pair containment from fork_graph.json.
    Returns: {(repoA, repoB): (containment_of_A, containment_of_B)}
      - containment_of_A = fraction of A tokens shared with B
      - containment_of_B = fraction of B tokens shared with A
    Both directions stored: lookup[(x, y)][0] = fraction of x contained in y
    """
    global _fork_graph_cache
    if _fork_graph_cache is not None:
        return _fork_graph_cache

    if not os.path.exists(FORK_GRAPH_PATH):
        _fork_graph_cache = {}
        return _fork_graph_cache

    with open(FORK_GRAPH_PATH) as f:
        data = json.load(f)

    lookup = {}
    name_lookup = {}  # repo name (after @@) based lookup for fuzzy matching
    for fp in data.get("fork_pairs", []):
        a, b = fp["a"], fp["b"]
        c_ab = fp["containment_ab"]  # fraction of A shared with B
        c_ba = fp["containment_ba"]  # fraction of B shared with A
        lookup[(a, b)] = (c_ab, c_ba)
        lookup[(b, a)] = (c_ba, c_ab)
        # Name-based lookup (for org name differences like kvrockslabs vs apache)
        a_name = a.split("@@")[-1].lower() if "@@" in a else a.lower()
        b_name = b.split("@@")[-1].lower() if "@@" in b else b.lower()
        key = (a_name, b_name)
        # Keep the highest containment if multiple pairs match same name
        if key not in name_lookup or c_ab > name_lookup[key][0]:
            name_lookup[key] = (c_ab, c_ba)
        rkey = (b_name, a_name)
        if rkey not in name_lookup or c_ba > name_lookup[rkey][0]:
            name_lookup[rkey] = (c_ba, c_ab)

    _fork_graph_cache = (lookup, name_lookup)
    print(f"  Loaded fork graph: {len(data.get('fork_pairs', []))} pairs")
    return _fork_graph_cache


def apply_fork_detection(verified: list) -> list:
    """
    Fork FP detection: if two TP candidates are a fork pair, mark the weaker one as FP.

    Two modes:
      Mode 1 (directional): asymmetric containment -> the more-contained side is the fork
      Mode 2 (bidirectional): symmetric or ambiguous containment -> filter the lower-enrichment side

    e.g. tporadowski 72.9% in redis, redis 40.8% in tporadowski -> tporadowski is the fork
        mozjpeg 24.4% in libjpeg_turbo, libjpeg_turbo 58.6% in mozjpeg -> ambiguous -> filter the lower-enr side
    """
    result = load_fork_graph()
    if not result:
        return verified

    fork_lookup, name_lookup = result

    def get_fork_pair(repo_b, repo_a):
        """Exact match first, then name-based fuzzy match."""
        pair = fork_lookup.get((repo_b, repo_a))
        if pair:
            return pair
        # Fuzzy: try repo name only
        b_name = repo_b.split("@@")[-1].lower() if "@@" in repo_b else repo_b.lower()
        a_name = repo_a.split("@@")[-1].lower() if "@@" in repo_a else repo_a.lower()
        return name_lookup.get((b_name, a_name))

    tp_repos = [v for v in verified if v['verdict'] == 'TP']
    marked_fp = set()

    # Pass 1: directional fork detection (original logic -- keeps the matched_count condition)
    for b in tp_repos:
        if b['repo'] in marked_fp:
            continue
        best_original = None
        best_containment = 0.0

        for a in tp_repos:
            if a['repo'] == b['repo'] or a['repo'] in marked_fp:
                continue

            pair = get_fork_pair(b['repo'], a['repo'])
            if not pair:
                continue

            c_b_in_a = pair[0]  # containment of B in A
            c_a_in_b = pair[1]  # containment of A in B

            # Directional fork conditions (all must hold):
            # 1. B is contained in A by at least FORK_MIN_CONTAINMENT
            # 2. A is also contained in B by at least FORK_MIN_REVERSE_CONTAINMENT
            # 3. B is more contained than A (B is the fork)
            # 4. containment asymmetry >= FORK_MIN_ASYMMETRY
            # 5. B.matched <= A.matched (prevents direction reversal)
            # 6. matched-token overlap >= 50% (forks match the same tokens,
            #    bundles match different tokens -- 0% vs 96%)
            # Sig size ratio guard: a small independent library cannot be a fork of a large bundle app.
            # True forks have similar sig sizes (e.g., mozjpeg/libjpeg-turbo ratio=0.81).
            # Bundle relationships have very different sizes (e.g., jemalloc/arangodb ratio=0.015).
            sig_ratio = b['component_total'] / max(a['component_total'], 1)
            if (c_b_in_a >= FORK_MIN_CONTAINMENT and
                    c_a_in_b >= FORK_MIN_REVERSE_CONTAINMENT and
                    c_b_in_a > c_a_in_b and
                    (c_b_in_a - c_a_in_b) >= FORK_MIN_ASYMMETRY and
                    b['matched_count'] <= a['matched_count'] and
                    sig_ratio >= 0.05):
                # Check matched token overlap to distinguish fork vs bundle
                b_matched = b.get('_matched', set())
                a_matched = a.get('_matched', set())
                if b_matched:
                    match_overlap = len(b_matched & a_matched) / len(b_matched)
                    if match_overlap < 0.5:
                        continue  # independent library bundled by A, not a fork
                if c_b_in_a > best_containment:
                    best_original = a
                    best_containment = c_b_in_a

        if best_original:
            b['verdict'] = 'fork'
            b['flags'].append('fork_of')
            b['fork_of'] = best_original['repo']
            b['fork_containment'] = round(best_containment, 4)
            marked_fp.add(b['repo'])

    # Pass 2: bidirectional fork dedup -- only fork pairs with very high containment
    # cases Pass 1 misses: the fork has a larger sig than the parent, reversing the containment direction
    # e.g. mozjpeg (fork) has a larger sig than libjpeg-turbo (parent) -> Pass 1 containment condition fails
    # high max_containment (>= 0.7) = the two repos are clearly variants of the same codebase
    FORK_BIDIR_MIN_CONTAINMENT = 0.7  # strong fork relations only (more conservative than 0.5)
    tp_repos = [v for v in verified if v['verdict'] == 'TP']
    processed_pairs = set()

    for i, b in enumerate(tp_repos):
        if b['repo'] in marked_fp:
            continue
        for j, a in enumerate(tp_repos):
            if i >= j or a['repo'] == b['repo'] or a['repo'] in marked_fp:
                continue

            pair_key = tuple(sorted([a['repo'], b['repo']]))
            if pair_key in processed_pairs:
                continue

            pair = get_fork_pair(b['repo'], a['repo'])
            if not pair:
                continue

            c_b_in_a = pair[0]
            c_a_in_b = pair[1]
            max_cont = max(c_b_in_a, c_a_in_b)

            # strong fork pair: max containment >= 0.7 (clear codebase variant)
            if (max_cont >= FORK_BIDIR_MIN_CONTAINMENT and
                    min(c_b_in_a, c_a_in_b) >= FORK_MIN_REVERSE_CONTAINMENT):
                # Check matched token overlap to distinguish fork vs bundle
                b_matched = b.get('_matched', set())
                a_matched = a.get('_matched', set())
                if b_matched and a_matched:
                    smaller = b_matched if len(b_matched) <= len(a_matched) else a_matched
                    larger = a_matched if len(b_matched) <= len(a_matched) else b_matched
                    match_overlap = len(smaller & larger) / len(smaller)
                    if match_overlap < 0.5:
                        continue  # independent libraries, not forks
                processed_pairs.add(pair_key)
                # filter the lower-enrichment side
                if b.get('enrichment', 0) <= a.get('enrichment', 0):
                    loser, winner = b, a
                else:
                    loser, winner = a, b

                loser['verdict'] = 'fork'
                loser['flags'].append('fork_dedup')
                loser['fork_of'] = winner['repo']
                loser['fork_containment'] = round(max_cont, 4)
                marked_fp.add(loser['repo'])

    return verified


# ──────────────────────────────────────────────
# Per-candidate verification
# ──────────────────────────────────────────────
def compute_enrichment(sig_hashes: set, matched_count: int, pre_df: dict) -> float:
    """
    Enrichment score = observed / expected.
    expected = sum df(h)/N over all h in the component (sum of P(h appears in a random binary)).
    enrichment > 1.0 -> better than chance (TP signal); <= 1.0 -> at or below chance (FP).
    """
    if not sig_hashes or matched_count == 0:
        return 0.0
    expected = sum(pre_df.get(h, 1) / N_REPOS_INITIAL for h in sig_hashes)
    if expected <= 0:
        return float('inf')
    return matched_count / expected


def verify_candidate(
    repo: str,
    query_tokens: set,
    component_total: int,
    is_stripped: bool = False,
    enrichment_string: float = 0.0,
) -> dict:
    """
    Verify a single candidate.
    Returns dict with all metrics + verdict.
    """
    sig_set = load_sig(repo)
    matched = query_tokens & sig_set
    matched_count = len(matched)
    coverage = matched_count / component_total if component_total > 0 else 0.0

    # quality evidence based on pre-purge DF
    pre_df = load_pre_purge_df()
    quality_matched = sum(1 for h in matched if pre_df.get(h, 1) < MAX_QUALITY_DF) if pre_df else matched_count

    # enrichment score: based on the componentDB sig
    enrichment = compute_enrichment(sig_set, matched_count, pre_df)

    # For stripped binaries: also compute DF-filtered enrichment locally
    enrichment_df100_local = 0.0
    if is_stripped and pre_df and matched_count > 0:
        MAX_EVIDENCE_DF = 100
        low_df_matched = {h for h in matched if pre_df.get(h, 1) <= MAX_EVIDENCE_DF}
        if low_df_matched:
            low_df_sig = {h for h in sig_set if pre_df.get(h, 1) <= MAX_EVIDENCE_DF}
            if low_df_sig:
                low_df_exp = sum(pre_df.get(h, 1) / N_REPOS_INITIAL for h in low_df_sig)
                enrichment_df100_local = len(low_df_matched) / low_df_exp if low_df_exp > 0 else 0.0

    if is_stripped and enrichment_df100_local > 0:
        # Stripped: DF-filtered enrichment is primary (removes noise FPs)
        effective_enrichment = enrichment_df100_local
    elif is_stripped:
        effective_enrichment = max(enrichment, enrichment_string)
    else:
        effective_enrichment = enrichment

    # funcDate lookup
    funcdate = load_funcdate(repo)
    dates = [funcdate[h] for h in matched if h in funcdate]

    # sliding window
    win = sliding_window_peak(dates)

    verdict = "TP"
    flags = []

    # 1) Adaptive MIN_MATCHED threshold based on enrichment score
    # Higher enrichment = stronger statistical signal per match = fewer matches needed
    if is_stripped:
        # Stripped: fewer tokens available → lower thresholds
        if effective_enrichment > 10:
            adaptive_min = 5
        elif effective_enrichment > 1.0:
            adaptive_min = 8
        else:
            adaptive_min = 15
    else:
        if enrichment > 50:
            adaptive_min = 5
        elif enrichment > 10:
            adaptive_min = 10
        elif enrichment > 2:
            adaptive_min = 20
        else:
            adaptive_min = MIN_MATCHED  # 30

    if matched_count < adaptive_min:
        verdict = "FP"
        flags.append("insufficient_evidence")

    # 2) Enrichment > 1.0 filter — below random expectation = noise
    if verdict != "FP" and effective_enrichment <= 1.0:
        verdict = "FP"
        flags.append("low_enrichment")

    if win['peak_ratio'] < MIN_PEAK_RATIO and matched_count >= adaptive_min:
        flags.append("low_date_concentration")

    quality_ratio = quality_matched / matched_count if matched_count > 0 else 0.0

    return {
        'repo': repo,
        'matched_count': matched_count,
        'quality_matched': quality_matched,
        'quality_ratio': round(quality_ratio, 4),
        'component_total': component_total,
        'coverage': coverage,
        'enrichment': round(enrichment, 2),
        'dates_found': len(dates),
        'date_min': win['date_min'],
        'date_max': win['date_max'],
        'date_range_days': win['date_range_days'],
        'peak_ratio': win['peak_ratio'],
        'peak_start': win['peak_start'],
        'peak_end': win['peak_end'],
        'verdict': verdict,
        'flags': flags,
        '_dates': dates,  # for cross-candidate comparison (not emitted)
        '_matched': matched,  # for cross-candidate token-overlap comparison
    }


BUNDLER_MATCHED_RATIO = 0.40   # B.matched < A.matched * ratio -> possible bundler
BUNDLER_DATE_RANGE_RATIO = 0.4  # B.date_range_days < A.date_range_days * ratio -> possible bundler
BUNDLER_MAX_DATE_GAP_DAYS = 2920  # if B.date_max is older than A.date_max by more than this, not a bundler (8 years)
## BUNDLER_STRONG_ENRICHMENT removed — ES no longer exempts bundler check.
## All candidates go through bundler detection regardless of enrichment.

# Manual FP override map (repo -> reason). Empty by default.
MANUAL_FP_REPOS: dict[str, str] = {}


def apply_cross_candidate_bundler_check(verified: list) -> list:
    """
    Detect bundler FPs by comparing date ranges with higher-ranked candidates.
    verified is a list sorted by descending similarity.

    Bundler conditions (all must hold):
      1. >= 75% of B dates fall within A date range (containment)
      2. B.matched_count < A.matched_count * BUNDLER_MATCHED_RATIO (B matched far fewer)
      3. B.date_range_days < A.date_range_days * BUNDLER_DATE_RANGE_RATIO (B date range far narrower)

    (ES-based exemption removed — all candidates go through bundler check)
    """
    confirmed_tps = []

    for b in verified:
        if b['verdict'] != 'TP':
            continue  # already FP/bundler/fork

        is_bundler = False
        for a in confirmed_tps:
            if not a['date_min'] or not b['date_min']:
                continue

            # condition 0: if B predates A, B cannot be a bundler of A
            # (prevents an older library from being misjudged as a bundler of a newer project)
            if b['date_min'] < a['date_min']:
                continue

            # condition 0b: not a bundler if B last activity precedes A by more than BUNDLER_MAX_DATE_GAP_DAYS
            # (prevents an old library like freetype from being misjudged as a bundler of a recent project)
            b_dmax = parse_date(b['date_max'])
            a_dmax = parse_date(a['date_max'])
            if b_dmax and a_dmax and (a_dmax - b_dmax).days > BUNDLER_MAX_DATE_GAP_DAYS:
                continue

            # condition 2: matched_count ratio (B must be far fewer than A)
            if b['matched_count'] > a['matched_count'] * BUNDLER_MATCHED_RATIO:
                continue  # B matched enough -> independent component

            # condition 3: date_range_days ratio (B date range must be far narrower than A)
            if (a['date_range_days'] > 0 and
                    b['date_range_days'] > a['date_range_days'] * BUNDLER_DATE_RANGE_RATIO):
                continue  # B date range relatively wide -> independent component

            # condition 1: date containment
            contain_ratio = date_containment_ratio(
                b['_dates'], a['date_min'], a['date_max']
            )
            if contain_ratio >= BUNDLER_DATE_CONTAIN_THRESH:
                # condition 4: token overlap -- B matched tokens must be mostly
                # contained in A matched tokens to be a bundler (many independent tokens => independent component)
                b_matched = b.get('_matched', set())
                a_matched = a.get('_matched', set())
                if b_matched and a_matched:
                    overlap = len(b_matched & a_matched)
                    token_contain = overlap / len(b_matched) if len(b_matched) > 0 else 0
                    if token_contain < 0.5:
                        # more than 50% of B tokens do not overlap A -> independent component
                        continue

                b['bundler_of'] = a['repo']
                b['bundler_date_contain_ratio'] = round(contain_ratio, 3)
                b['verdict'] = 'bundler'
                b['flags'].append('bundler_date_contained')
                is_bundler = True
                break

        if not is_bundler and b['verdict'] == 'TP':
            confirmed_tps.append(b)

    return verified


# ──────────────────────────────────────────────
# Main verification for one binary result
# ──────────────────────────────────────────────
def query_tokens_from_result(binary_result: dict) -> set | None:
    """Reuse query_token_hashes from the detection JSON if present (accuracy first)."""
    hashes = binary_result.get('query_token_hashes')
    if hashes:
        return set(hashes)
    return None


def verify_binary_result(binary_result: dict, query_tokens: set, top_n: int = 30) -> list:
    """
    Verify the candidates in a detection result.
    binary_result: a results[i] dict from the detection JSON
    query_tokens: the binary full query token hash set
    """
    candidates = binary_result.get('results', [])
    verified = []

    for cand in candidates[:top_n]:
        repo = cand['repo']
        sig_set = load_sig(repo)
        component_total = len(sig_set)
        if component_total == 0:
            continue

        v = verify_candidate(repo, query_tokens, component_total)
        v['similarity'] = cand.get('similarity', 0.0)
        v['retrieval_rank'] = candidates.index(cand) + 1
        verified.append(v)

    # manual FP override (known FPs not handled by the automatic conditions)
    for v in verified:
        if v['verdict'] == 'TP' and v['repo'] in MANUAL_FP_REPOS:
            v['verdict'] = 'FP'
            v['flags'].append('manual_fp')
            v['manual_fp_reason'] = MANUAL_FP_REPOS[v['repo']]

    # fork detection first (avoids misclassifying a fork as a bundler)
    verified = apply_fork_detection(verified)

    # cross-candidate bundler check
    verified = apply_cross_candidate_bundler_check(verified)

    # if bundler_of points to a fork FP, update it to the fork parent
    for v in verified:
        if 'bundler_of' in v:
            target = v['bundler_of']
            for other in verified:
                if other['repo'] == target and 'fork_of' in other:
                    v['bundler_of'] = other['fork_of']
                    break

    # quality_ratio filter: remove ecosystem FPs
    if MIN_QUALITY_RATIO > 0:
        for v in verified:
            if v['verdict'] == 'TP' and v.get('quality_ratio', 0) < MIN_QUALITY_RATIO:
                v['verdict'] = 'FP'
                v['flags'].append('low_quality_ratio')

    # remove internal fields (clean up output)
    for v in verified:
        v.pop('_dates', None)
        v.pop('_matched', None)

    return verified


# ──────────────────────────────────────────────
# Output
# ──────────────────────────────────────────────
def write_evaluation_summary(all_verified: dict, detection_results: dict, output_path: str):
    """
    Save verification results as a markdown evaluation summary.
    all_verified: {binary_name: [verified_candidate, ...], ...}
    detection_results: {binary_name: detection_json_dict, ...} -- metadata such as query token counts
    output_path: path of the .md file to write
    """
    lines = []
    lines.append(f"# BinCENT Evaluation Summary")
    lines.append(f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")

    # ── Pipeline Configuration ──
    lines.append("## Pipeline Configuration")
    lines.append(f"- **Verification**: enrichment score (observed/expected), adaptive MIN_MATCHED = 5/10/20/{MIN_MATCHED}")
    lines.append(f"- **FORK_MIN_CONTAINMENT**: {FORK_MIN_CONTAINMENT}")
    lines.append(f"- **N_REPOS_INITIAL**: {N_REPOS_INITIAL}")
    lines.append(f"- **MIN_QUALITY_RATIO**: {MIN_QUALITY_RATIO}")
    lines.append("")

    # ── Overall Results Table ──
    lines.append("## Overall Results")
    lines.append("")
    lines.append("| Binary | Query Tokens | Detected | Bundler | Fork | FP | Precision |")
    lines.append("|--------|-------------|----------|---------|------|----|-----------|")

    total_tp, total_bundler, total_fork, total_fp = 0, 0, 0, 0
    binary_summaries = []

    for binary_name, verified in all_verified.items():
        tp = sum(1 for v in verified if v['verdict'] == 'TP')
        bundler = sum(1 for v in verified if v['verdict'] == 'bundler')
        fork = sum(1 for v in verified if v['verdict'] == 'fork')
        fp = sum(1 for v in verified if v['verdict'] == 'FP')
        total_tp += tp
        total_bundler += bundler
        total_fork += fork
        total_fp += fp

        det = detection_results.get(binary_name, {})
        query_tokens = det.get('query_tokens', len(det.get('query_token_hashes', [])))
        # precision = TP / (TP + FP); bundler/fork are correctly filtered -> not counted as FP
        precision = tp / (tp + fp) * 100 if (tp + fp) > 0 else 100.0
        lines.append(f"| {binary_name} | {query_tokens:,} | {tp} | {bundler} | {fork} | {fp} | {precision:.1f}% |")
        binary_summaries.append((binary_name, query_tokens, tp, bundler, fork, fp, verified))

    total_prec = total_tp / (total_tp + total_fp) * 100 if (total_tp + total_fp) > 0 else 100.0
    lines.append(f"| **Total** | | **{total_tp}** | **{total_bundler}** | **{total_fork}** | **{total_fp}** | **{total_prec:.1f}%** |")
    lines.append("")

    # ── Bundler/Fork Filtering Summary (separate achievement) ──
    if total_bundler + total_fork > 0:
        lines.append("### Bundler/Fork Filtering (Correctly Identified)")
        lines.append("")
        lines.append(f"- **Bundler**: {total_bundler} repos correctly identified as bundling a detected TP")
        lines.append(f"- **Fork**: {total_fork} repos correctly identified as forks of a detected TP")
        lines.append(f"- **Total filtered**: {total_bundler + total_fork} (not counted as FP)")
        lines.append("")

    # ── FP Breakdown (only real FP, not bundler/fork) ──
    fp_reasons = defaultdict(int)
    for _, verified in all_verified.items():
        for v in verified:
            if v['verdict'] == 'FP':
                if 'manual_fp' in v.get('flags', []):
                    fp_reasons['manual_fp'] += 1
                elif 'low_quality_ratio' in v.get('flags', []):
                    fp_reasons['low_quality_ratio'] += 1
                elif 'low_enrichment' in v.get('flags', []):
                    fp_reasons['low_enrichment'] += 1
                elif 'insufficient_evidence' in v.get('flags', []):
                    fp_reasons['insufficient_evidence'] += 1
                else:
                    fp_reasons['other'] += 1

    if total_fp > 0:
        lines.append("### FP Breakdown")
        lines.append("")
        lines.append("| FP Reason | Count | Description |")
        lines.append("|-----------|-------|-------------|")
        reason_desc = {
            'insufficient_evidence': f'match < adaptive_min (5/10/20/{MIN_MATCHED} by enrichment), random noise',
            'low_enrichment': 'enrichment <= 1.0, below random expectation',
            'manual_fp': 'Known FP (manually overridden)',
            'other': 'Other reasons',
        }
        for reason in ['insufficient_evidence', 'low_enrichment', 'manual_fp', 'other']:
            if fp_reasons.get(reason, 0) > 0:
                lines.append(f"| {reason} | {fp_reasons[reason]} | {reason_desc.get(reason, '')} |")
        lines.append("")

    # ── Detailed per-binary tables ──
    for binary_name, query_tokens, tp, bundler, fork, fp, verified in binary_summaries:
        lines.append("---")
        lines.append("")
        lines.append(f"### {binary_name}")
        lines.append(f"Query: {query_tokens:,} tokens")
        lines.append("")

        tps = [v for v in verified if v['verdict'] == 'TP']
        bundlers = [v for v in verified if v['verdict'] == 'bundler']
        forks = [v for v in verified if v['verdict'] == 'fork']
        fps = [v for v in verified if v['verdict'] == 'FP']

        # TP table
        if tps:
            lines.append(f"#### Detected Components ({len(tps)} TP)")
            lines.append("| Rank | Component | Matched | Enrichment | Coverage | Version Period |")
            lines.append("|------|-----------|---------|------------|----------|---------------|")
            for v in tps:
                rank = v.get('retrieval_rank', '?')
                cov = v['coverage'] * 100
                date_range = ""
                if v.get('date_min') and v.get('date_max'):
                    date_range = f"{v['date_min']} ~ {v['date_max'][:7]}"
                elif v.get('date_min'):
                    date_range = f"{v['date_min']}"
                lines.append(f"| {rank} | {v['repo']} | {v['matched_count']:,} | {v['enrichment']:.2f} | {cov:.1f}% | {date_range} |")
            lines.append("")

        # Bundler table
        if bundlers:
            lines.append(f"#### Correctly Filtered: Bundler ({len(bundlers)})")
            lines.append("| Rank | Candidate | Matched | Enrichment | Bundler Of |")
            lines.append("|------|-----------|---------|------------|------------|")
            for v in bundlers:
                rank = v.get('retrieval_rank', '?')
                bundler_of = v.get('bundler_of', '?')
                lines.append(f"| {rank} | {v['repo']} | {v['matched_count']:,} | {v['enrichment']:.2f} | {bundler_of} |")
            lines.append("")

        # Fork table
        if forks:
            lines.append(f"#### Correctly Filtered: Fork ({len(forks)})")
            lines.append("| Rank | Candidate | Matched | Enrichment | Fork Of | Containment |")
            lines.append("|------|-----------|---------|------------|---------|-------------|")
            for v in forks:
                rank = v.get('retrieval_rank', '?')
                fork_of = v.get('fork_of', '?')
                containment = v.get('fork_containment', '?')
                lines.append(f"| {rank} | {v['repo']} | {v['matched_count']:,} | {v['enrichment']:.2f} | {fork_of} | {containment} |")
            lines.append("")

        # FP table (only real FP)
        if fps:
            lines.append(f"#### False Positives ({len(fps)} FP)")
            lines.append("| Rank | Candidate | Matched | Enrichment | Reason |")
            lines.append("|------|-----------|---------|------------|--------|")
            for v in fps:
                rank = v.get('retrieval_rank', '?')
                reason = ""
                if 'manual_fp' in v.get('flags', []):
                    reason = f"manual_fp: {v.get('manual_fp_reason', '')}"
                elif 'low_enrichment' in v.get('flags', []):
                    reason = "low_enrichment"
                elif 'insufficient_evidence' in v.get('flags', []):
                    reason = "insufficient_evidence"
                else:
                    reason = ', '.join(v.get('flags', []))
                lines.append(f"| {rank} | {v['repo']} | {v['matched_count']:,} | {v['enrichment']:.2f} | {reason} |")
            lines.append("")

    # ── Enrichment distribution ──
    lines.append("---")
    lines.append("")
    lines.append("## Key Metrics")
    lines.append("")
    lines.append("### Enrichment Score Distribution")

    all_tps = [v for verified in all_verified.values() for v in verified if v['verdict'] == 'TP']

    if all_tps:
        min_tp = min(v['enrichment'] for v in all_tps)
        max_tp = max(v['enrichment'] for v in all_tps)
        min_tp_repo = min(all_tps, key=lambda v: v['enrichment'])['repo']
        max_tp_repo = max(all_tps, key=lambda v: v['enrichment'])['repo']
        lines.append(f"- **All {len(all_tps)} TPs**: enrichment >= {min_tp:.2f} "
                     f"(min: {min_tp_repo} {min_tp:.2f}, max: {max_tp_repo} {max_tp:.2f})")
    lines.append("")

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')

    print(f"\nSaved evaluation summary: {output_path}")


def print_verified(binary_name: str, verified: list, show_dates: bool = True):
    print(f"\n{'='*80}")
    print(f"  VERIFICATION: {binary_name}")
    print(f"{'='*80}")
    print(f"{'Rank':<5} {'Repo':<40} {'Verdict':<8} {'Match':<7} {'Qual':<6} {'QR':<6} {'Enrich':<8} {'Cov%':<7} "
          f"{'PeakR':<7} {'DateRange':<22} {'Flags'}")
    print("-" * 148)
    for v in verified:
        rank = v.get('retrieval_rank', '?')
        verdict = v['verdict']
        vstr = f"[{verdict}]"
        cov_pct = v['coverage'] * 100
        date_range = ""
        if v.get('date_min') and v.get('date_max'):
            date_range = f"{v['date_min']} ~ {v['date_max'][:7]}"
        flags = ','.join(v['flags']) if v['flags'] else ''
        if 'bundler_of' in v:
            flags += f" (bundler_of={v['bundler_of']})"
        if 'fork_of' in v:
            flags += f" (fork_of={v['fork_of']}, containment={v.get('fork_containment', '?')})"
        peak_r = v.get('peak_ratio', 0.0)
        qual = v.get('quality_matched', '?')
        qr = v.get('quality_ratio', 0.0)
        enrich = v.get('enrichment', 0.0)
        print(f"#{rank:<4} {v['repo']:<40} {vstr:<8} {v['matched_count']:<7} {qual:<6} "
              f"{qr:<6.3f} {enrich:<8.2f} {cov_pct:<7.3f} {peak_r:<7.3f} {date_range:<22} {flags}")
    tp_count = sum(1 for v in verified if v['verdict'] == 'TP')
    bundler_count = sum(1 for v in verified if v['verdict'] == 'bundler')
    fork_count = sum(1 for v in verified if v['verdict'] == 'fork')
    fp_count = sum(1 for v in verified if v['verdict'] == 'FP')
    print(f"\n  Summary: {tp_count} TP, {bundler_count} bundler, {fork_count} fork, {fp_count} FP (out of {len(verified)} verified)")


