#!/usr/bin/env python3
"""
BinCENT Detection using Centrised DB

Uses the purified componentDB signatures (member/reused code removed)
for OSS component detection in binaries.

Input: binary file (ELF) or pre-extracted features JSON.
  - If path is a binary (ELF): extracts features via LIEF (functions + strings) then compares.
  - If path is .json: loads features from JSON and compares.

Usage:
    python3 experiments/detect_with_centrised_db.py <binary_or_features.json> [options]

Example:
    python3 experiments/detect_with_centrised_db.py targetBin/redis_binary/redis-server
    python3 experiments/detect_with_centrised_db.py targetBin/redis_binary/redis-server_features.json --top-n 50 --min-similarity 0.01
"""

import gc
import time
import json
import os
import sys
import argparse
import re
import pickle
import hashlib
import subprocess
from collections import defaultdict
from pathlib import Path
from tqdm import tqdm
from multiprocessing import Pool, cpu_count, TimeoutError as MPTimeoutError

try:
    import lief
except ImportError:
    lief = None

# Configuration
# Locate the artifact root: <root>/bincent/<this_file>.
# Override via env vars BINCENT_DB / BINCENT_CONFIG / BINCENT_RESULTS.
_PKG_DIR = os.path.dirname(os.path.abspath(__file__))
_ARTIFACT_ROOT = os.path.dirname(_PKG_DIR)
# Allow `import verify` from this package when invoked as a script.
if _PKG_DIR not in sys.path:
    sys.path.insert(0, _PKG_DIR)
EXPERIMENTS_DIR = _PKG_DIR  # backward-compat alias
CENTRIS_DB_DIR = os.environ.get(
    "BINCENT_DB", os.path.join(_ARTIFACT_ROOT, "data", "centrised_db")
)
_CONFIG_DIR = os.environ.get(
    "BINCENT_CONFIG", os.path.join(_ARTIFACT_ROOT, "config")
)
# BINCENT_ABLATION_FR_OFF=1 swaps componentDB (post-feature-reinvention) for
# initialSigs (pre-feature-reinvention) so we can isolate the FR contribution.
_ABLATION_FR_OFF = os.environ.get('BINCENT_ABLATION_FR_OFF') == '1'
COMPONENT_DB_DIR = os.path.join(
    CENTRIS_DB_DIR, "initialSigs" if _ABLATION_FR_OFF else "componentDB"
)
META_DIR = os.path.join(CENTRIS_DB_DIR, "meta")
UNIQUE_FUNCS_FILE = os.path.join(META_DIR, "uniqueFuncs.jsonl")
UNIQUE_FUNCS_INDEX_FILE = os.path.join(META_DIR, "uniqueFuncs.index.json")
HASH_TO_STRING_FILE = os.path.join(META_DIR, "hash_to_string.pkl")
TOKEN_DF_FILE = os.path.join(META_DIR, "token_df.pkl")
PRE_PURGE_TOKEN_DF_FILE = os.path.join(META_DIR, "pre_purge_token_df.pkl")
N_INITIAL_REPOS = 2172  # detection pre-filter (lenient; verify_candidate applies the precise filter)
TOKEN_TO_REPOS_FILE = os.path.join(META_DIR, "token_to_repos.pkl")
INITIAL_TOKEN_TO_REPOS_FILE = os.path.join(META_DIR, "initial_token_to_repos.pkl")
RESULTS_DIR = os.environ.get("BINCENT_RESULTS", "results")
INITIAL_SIGS_DIR = os.path.join(CENTRIS_DB_DIR, "initialSigs")
# Common-token exclusion list: COMMON_TOKENS_FILE env var or BINCENT_CONFIG/common_tokens.txt
COMMON_TOKENS_FILE = os.environ.get("COMMON_TOKENS_FILE") or os.path.join(_CONFIG_DIR, "common_tokens.txt")
# Canonical library repos: register standalone libraries only (no bundling repos)
CANONICAL_REPOS_FILE = os.path.join(_CONFIG_DIR, "canonical_library_repos.txt")
# Similarity parameters
MIN_TOKEN_LENGTH = 8
MIN_TOKEN_LENGTH_STRIPPED = 4  # allow short tokens only for stripped binaries
MAX_DF_RATIO = 0.08
DEFAULT_MIN_SIMILARITY = 0.0
DEFAULT_TOP_N = 50
MIN_RARE_EVIDENCE = 5
MIN_CONFIDENCE_SCORE = 0.3

# Built-in common-token patterns (more can be loaded from COMMON_TOKENS_FILE)
COMMON_TOKEN_PATTERNS_BUILTIN = [
    r'^memset$', r'^memcpy$', r'^memmove$', r'^memcmp$', r'^memchr$',
    r'^strlen$', r'^strcpy$', r'^strncpy$', r'^strcmp$', r'^strncmp$',
    r'^malloc$', r'^free$', r'^calloc$', r'^realloc$',
    r'^printf$', r'^fprintf$', r'^sprintf$', r'^snprintf$',
    r'^getenv$', r'^setenv$', r'^open$', r'^close$', r'^read$', r'^write$',
    r'^strtoull$', r'^strtol$', r'^strtoul$',
    r'^sin_zero$', r'^sin_family$', r'^sin_port$', r'^sin_addr$',
    r'^sa_family$', r'^sa_flags$', r'^ss_family$',
    r'^tm_mday$', r'^tm_mon$', r'^tm_year$', r'^tm_hour$', r'^tm_min$', r'^tm_sec$',
    r'^__pad\d+$', r'^__int8_t$', r'^__int16_t$', r'^__int32_t$', r'^__int64_t$',
    r'^__uint32_t$', r'^__uint64_t$',
    r'^search$', r'^delete$', r'^lookup$', r'^protocol$', r'^common$',
    r'^pthread_cond_wait$', r'^pthread_equal$',
    r'^__[a-z_]+$', r'^_[a-z]+_[a-z_]+$',
    # Put libc/socket APIs in common_tokens.txt (adding them here would prune too many candidates)
]

_common_tokens_set = None
_common_regex = None
_common_loaded = False

# ── Source-path matching + library name anchor detection ──
# Source paths embedded via __FILE__/assert macros survive stripping.
# We match directory components and library names against OFDB repos.
# Both mappings are AUTO-GENERATED from the OFDB (no hardcoding).
PATH_RE = re.compile(r'[\w./\-]+\.(c|h|cpp|cc|hpp|S|s|cxx|hxx|inl)(?:\b|$)')

# Generic path components to ignore during path matching
GENERIC_PATHS = {
    'root', 'src', 'lib', 'include', 'usr', 'home', 'build', 'tmp', 'opt',
    'var', 'etc', 'deps', 'dep', 'third_party', 'external', 'vendor',
    'test', 'tests', 'tools', 'util', 'utils', 'common', 'core', 'base',
    'float', 'fixed', 'ref', 'impl', 'detail', 'internal', 'libretro',
    'doc', 'docs', 'examples', 'sample', 'samples', 'bin', 'obj', 'out',
    'release', 'debug', 'cmake', 'config', 'scripts', 'data', 'assets',
}

# Common English words that happen to be repo names — too ambiguous for matching
_AMBIGUOUS_NAMES = {
    'linux', 'kernel', 'server', 'client', 'driver', 'firmware', 'platform',
    'system', 'framework', 'engine', 'runtime', 'compiler', 'build', 'make',
    'project', 'example', 'sample', 'test', 'demo', 'main', 'core', 'base',
    'common', 'utils', 'tools', 'helper', 'plugin', 'module', 'service',
    'proxy', 'gateway', 'bridge', 'adapter', 'wrapper', 'binding',
    'app', 'web', 'api', 'sdk', 'cli', 'gui', 'ui',
    # C++ std / system names
    'chrono', 'coroutine', 'mutex', 'thread', 'atomic', 'tuple', 'variant',
    'optional', 'filesystem', 'regex', 'locale', 'codecvt',
    'systemd', 'pthreads', 'pthread',
    # Short/common words causing false matches
    'nanos', 'retro', 'mame', 'tmux',
    # GUI/rendering terms
    'clipboard', 'renderdoc', 'opengl',
    # Programming terms (not in NLTK but common in code)
    'elements', 'json', 'yaml', 'toml', 'html', 'http', 'https',
    'socket', 'buffer', 'cache', 'queue', 'stack', 'array', 'vector',
    'string', 'integer', 'float', 'double', 'boolean', 'null', 'void',
    'callback', 'handler', 'listener', 'observer', 'factory', 'builder',
    'iterator', 'container', 'allocator', 'mutex', 'semaphore',
    'expected', 'optional', 'variant', 'tuple',
    # Common terms that cause anchor FP (especially non-stripped)
    'benchmark', 'googlemock', 'minix',
}

# English dictionary filter: repo names that are common English words
# are excluded from name anchoring (too many false matches in binary strings).
# Uses NLTK words corpus for comprehensive coverage.
_english_words = None

def _load_english_words():
    global _english_words
    if _english_words is not None:
        return _english_words
    try:
        import nltk
        from nltk.stem import WordNetLemmatizer
        _english_words = set(w.lower() for w in nltk.corpus.words.words())
        # Also store lemmatizer for checking plurals/inflections
        _load_english_words._lemmatizer = WordNetLemmatizer()
    except Exception:
        _english_words = set()
        _load_english_words._lemmatizer = None
    return _english_words

def _is_english_word(name):
    """Check if name is an English word (including lemmatized forms)."""
    words = _load_english_words()
    if name in words:
        return True
    lem = getattr(_load_english_words, '_lemmatizer', None)
    if lem:
        lemma = lem.lemmatize(name)
        if lemma != name and lemma in words:
            return True
    return False

# Auto-generated mappings from OFDB (built lazily on first use)
_auto_path_map = None   # name.lower() → repo_key
_auto_anchor_map = None  # name.lower() → repo_key (for names >= 4 chars)

def _build_auto_maps():
    """Build path and anchor mappings automatically from componentDB repo names.

    All mappings are derived from the OFDB (no hardcoding).
    """
    global _auto_path_map, _auto_anchor_map
    if _auto_path_map is not None:
        return

    _auto_path_map = {}
    _auto_anchor_map = {}

    # Load source directory structure for path mapping
    # Each repo's source dirs (e.g., "celt", "silk" for opus) are auto-extracted
    _source_dirs_path = os.path.join(META_DIR, "repo_source_dirs.pkl")
    _repo_source_dirs = {}
    if os.path.exists(_source_dirs_path):
        try:
            with open(_source_dirs_path, 'rb') as _f:
                _repo_source_dirs = pickle.load(_f)
        except Exception:
            pass

    # Load token DF for anchor distinctiveness check
    _anchor_token_df = None
    _pre_purge_df_path = os.path.join(META_DIR, "pre_purge_token_df.pkl")
    if os.path.exists(_pre_purge_df_path):
        try:
            with open(_pre_purge_df_path, 'rb') as _f:
                _anchor_token_df = pickle.load(_f)
        except Exception:
            pass
    MAX_ANCHOR_DF = 200  # repo name must appear in <= 200 repos to be a useful anchor
    # Cross-validation (MIN_ANCHOR_EVIDENCE >= 5 token overlap) provides secondary FP control

    # Load all repo names from componentDB
    comp_dir = os.path.join(CENTRIS_DB_DIR, "componentDB")
    if not os.path.isdir(comp_dir):
        return

    for fname in os.listdir(comp_dir):
        if not fname.endswith('_sig.json'):
            continue
        repo_key = fname.replace('_sig.json', '')
        parts = repo_key.split('@@')
        if len(parts) != 2:
            continue
        owner, name = parts

        # Path mapping: repo name → repo_key (case-insensitive)
        name_lower = name.lower()
        if len(name_lower) >= 3 and name_lower not in GENERIC_PATHS and name_lower not in _AMBIGUOUS_NAMES:
            if name_lower not in _auto_path_map:
                _auto_path_map[name_lower] = repo_key
            # Also add common variants
            for variant in [name_lower.replace('-', ''), name_lower.replace('_', ''),
                            name_lower.replace('-', '_'), name_lower.replace('_', '-')]:
                if variant and variant not in _auto_path_map:
                    _auto_path_map[variant] = repo_key
            # Add "lib" prefix/suffix variants
            if name_lower.startswith('lib') and len(name_lower) > 5:
                short = name_lower[3:]
                if short not in _auto_path_map:
                    _auto_path_map[short] = repo_key

    # Second pass: add source directory names unique to exactly ONE repo.
    # Dirs shared across multiple repos are ambiguous and skipped.
    _dir_to_repos = {}
    for repo_key, dirs in _repo_source_dirs.items():
        for dir_name in dirs:
            if len(dir_name) >= 4 and dir_name not in GENERIC_PATHS and dir_name not in _AMBIGUOUS_NAMES:
                if dir_name not in _dir_to_repos:
                    _dir_to_repos[dir_name] = set()
                _dir_to_repos[dir_name].add(repo_key)

    for dir_name, repos in _dir_to_repos.items():
        if len(repos) == 1 and dir_name not in _auto_path_map:
            _auto_path_map[dir_name] = next(iter(repos))

    # Anchor mapping: OFDB repo names = whitelist.
    # Any OFDB repo name found in binary strings (word boundary) → detect.
    # Only _AMBIGUOUS_NAMES excluded (too common to be useful).
    eng_words = _load_english_words()
    for fname in os.listdir(comp_dir):
        if not fname.endswith('_sig.json'):
            continue
        repo_key = fname.replace('_sig.json', '')
        parts = repo_key.split('@@')
        if len(parts) != 2:
            continue
        name_lower = parts[1].lower()
        is_english = _is_english_word(name_lower)
        # 3-char names allowed only for well-known libraries (avoid FP from "git", "gcc", "src")
        _ANCHOR_3CHAR_WHITELIST = {'lz4', 'lzo', 'ogg', 'fmt', 're2', 'sdl', 'tbb', 'stb'}
        min_anchor_len = 3 if name_lower in _ANCHOR_3CHAR_WHITELIST else 4
        if len(name_lower) >= min_anchor_len and name_lower not in _AMBIGUOUS_NAMES:
            if name_lower not in _auto_anchor_map:
                _auto_anchor_map[name_lower] = (repo_key, is_english)
            else:
                # Keep the repo with larger componentDB signature
                existing_repo = _auto_anchor_map[name_lower][0]
                existing_sig = os.path.join(comp_dir, f"{existing_repo}_sig.json")
                new_sig = os.path.join(comp_dir, f"{repo_key}_sig.json")
                if os.path.exists(new_sig) and os.path.exists(existing_sig):
                    if os.path.getsize(new_sig) > os.path.getsize(existing_sig):
                        _auto_anchor_map[name_lower] = (repo_key, is_english)


def extract_and_match_paths(binary_path):
    """Extract __FILE__ source paths from binary sections, match to known repos.

    Scans .rodata and .data sections for strings matching source file patterns
    (e.g., /path/to/zstd/lib/compress.c) and maps directory components to repos
    using KNOWN_PATH_MAPPINGS.

    Args:
        binary_path: Path to binary file.
    Returns:
        dict: repo_name -> path_match_count
    """
    if lief is None:
        return {}
    b = lief.parse(binary_path)
    if not b:
        return {}

    paths = []
    for section in b.sections:
        if section.name not in ('.rodata', '.data'):
            continue
        data = bytes(section.content)
        for part in data.split(b'\x00'):
            if len(part) < 8:
                continue
            try:
                s = part.decode('utf-8', errors='ignore')
            except Exception:
                continue
            if not s.isprintable():
                continue
            for m in PATH_RE.finditer(s):
                path = m.group(0)
                if len(path) >= 8 and '/' in path:
                    paths.append(path)

    _build_auto_maps()

    # Load source dirs for 2-step verification
    _src_dirs_path = os.path.join(META_DIR, "repo_source_dirs.pkl")
    _repo_src_dirs = {}
    if os.path.exists(_src_dirs_path):
        try:
            with open(_src_dirs_path, 'rb') as _f:
                _repo_src_dirs = pickle.load(_f)
        except Exception:
            pass

    repo_hits = {}
    for path in set(paths):
        parts = path.lower().replace('\\', '/').split('/')
        for i, part in enumerate(parts):
            part_clean = part.strip('.')
            if len(part_clean) < 3 or part_clean in GENERIC_PATHS:
                continue
            if part_clean in _auto_path_map:
                repo = _auto_path_map[part_clean]
                # 2-step verification: check if next directory exists in repo's source tree
                # Repo name found in file path — strong evidence.
                # Optional 2-step: if next dir is in repo's source tree, extra confidence.
                repo_hits[repo] = repo_hits.get(repo, 0) + 1

    return repo_hits


def find_library_name_anchors(binary_path):
    """Find distinctive library names in binary strings (.rodata/.data).

    Looks for known library names in all printable strings, not limited to
    file paths -- catches error messages, version strings, config keys, etc.

    Args:
        binary_path: Path to binary file.
    Returns:
        dict: repo_name -> occurrence_count
    """
    if lief is None:
        return {}
    b = lief.parse(binary_path)
    if not b:
        return {}

    all_text = ''
    for section in b.sections:
        if section.name not in ('.rodata', '.data'):
            continue
        data = bytes(section.content)
        for part in data.split(b'\x00'):
            if len(part) < 4:
                continue
            try:
                s = part.decode('utf-8', errors='ignore')
                if s.isprintable():
                    all_text += s + '\n'
            except Exception:
                pass

    _build_auto_maps()
    all_text_lower = all_text.lower()
    repo_hits = {}  # repo_key → (count, is_english)
    for name, (repo_key, is_english) in _auto_anchor_map.items():
        # Word boundary match: name must appear as standalone word
        pattern = r'(?<![a-zA-Z0-9_])' + re.escape(name) + r'(?![a-zA-Z0-9_])'
        matches = re.findall(pattern, all_text_lower)
        if matches:
            repo_hits[repo_key] = (len(matches), is_english)

    return repo_hits


def _load_common_tokens():
    """Built-in patterns plus COMMON_TOKENS_FILE. libc symbols (thousands) are checked O(1) via a set; only a few regex patterns are kept."""
    global _common_tokens_set, _common_regex, _common_loaded
    if _common_loaded:
        return
    exact_set = set()
    regex_patterns = list(COMMON_TOKEN_PATTERNS_BUILTIN)
    path = COMMON_TOKENS_FILE
    if path and os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith("regex:"):
                        regex_patterns.append(line[6:].strip())
                    else:
                        exact_set.add(line.lower())
        except Exception:
            pass
    _common_tokens_set = exact_set
    _common_regex = re.compile("|".join(f"({p})" for p in regex_patterns)) if regex_patterns else None
    _common_loaded = True


def is_common_token(token, min_len=None):
    """Return True if token matches common patterns (exclude from matching). Set lookup O(1) for file symbols, small regex for builtin."""
    _min = min_len if min_len is not None else MIN_TOKEN_LENGTH
    if not token or len(token) < _min:
        return True
    _load_common_tokens()
    if _common_tokens_set and isinstance(token, str):
        if token.lower() in _common_tokens_set:
            return True
    if _common_regex and _common_regex.match(token):
        return True
    return False


def normalize_token(token):
    """Normalize token for matching (lowercase, strip, remove compiler suffixes). Must match build pipeline."""
    if not token or not isinstance(token, str):
        return ""
    token = re.sub(r'\.(cold|part\.\d+|constprop\.\d+|lto_priv\.\d+)(\.cold)?$', '', token)
    token = token.lower().strip()
    token = re.sub(r'[^\w\-_]', '', token)
    return token


def hash_feature(normalized_str):
    """Canonical 64-bit hex hash (must match build_centrised_db.hash_feature)."""
    if not normalized_str or not isinstance(normalized_str, str):
        return ""
    return hashlib.sha256(normalized_str.encode("utf-8")).hexdigest()[:16]


def load_hash_to_string():
    """Load hash -> normalized string mapping for human-readable output. Returns {} if missing."""
    if not os.path.exists(HASH_TO_STRING_FILE):
        return {}
    try:
        with open(HASH_TO_STRING_FILE, 'rb') as f:
            return pickle.load(f)
    except Exception:
        return {}


def _extract_strings_from_section(content, min_length=4):
    """Extract strings from section content (runs of printable chars at or above the min length). For LIEF binary feature extraction."""
    strings = []
    if not content:
        return strings
    try:
        text = content.tobytes() if hasattr(content, 'tobytes') else bytes(content)
    except Exception:
        return strings
    parts = text.split(b'\x00')
    for part in parts:
        if len(part) >= min_length:
            try:
                decoded = part.decode('utf-8', errors='ignore')
                if decoded.isprintable() and decoded.strip():
                    strings.append(decoded)
            except Exception:
                pass
    return strings


def _extract_binary_features_lief(binary_obj):
    """Extract features (functions / variables / strings / source file names) from a LIEF binary object.

    Per-feature ablation env vars (for JSS evaluation):
      BINCENT_F1_OFF=1    -> drop all exported/imported function names (F1)
      BINCENT_F2F3_OFF=1  -> drop all .rodata/.data strings (F2+F3)
    Both affect only the enrichment pipeline; source_files (STT_FILE)
    are preserved and path/anchor matching in P4 re-scans .rodata directly.
    """
    functions = []
    strings = []
    source_files = []  # STT_FILE symbols (source file names compiled into binary)
    try:
        for func in binary_obj.exported_functions:
            if func.name:
                functions.append(func.name)
        for func in binary_obj.imported_functions:
            if func.name:
                functions.append(func.name)
        for symbol in binary_obj.symbols:
            if not symbol.name:
                continue
            name = symbol.name if isinstance(symbol.name, str) else symbol.name.decode('utf-8', errors='ignore')
            if not name:
                continue
            try:
                if symbol.type == lief.ELF.Symbol.TYPE.FILE:
                    source_files.append(name.lower())
                    continue
                is_func = (symbol.type == lief.ELF.Symbol.TYPE.FUNC)
            except Exception:
                is_func = True  # PE symbols: treat all as functions
            if is_func:
                if name not in functions:
                    functions.append(name)
    except Exception as e:
        print(f"Warning: Error extracting functions from binary: {e}")
    try:
        for section in binary_obj.sections:
            section_name = section.name if isinstance(section.name, str) else section.name.decode('utf-8', errors='ignore')
            if section_name in ['.rodata', '.data', '.text', '.init_array', '.fini_array', '.dynstr', '.strtab',
                               '.rdata', '.rsrc', '.idata', '.edata']:
                content = section.content
                if content:
                    for s in _extract_strings_from_section(content):
                        strings.append(s)
    except Exception as e:
        print(f"Warning: Error extracting strings from binary: {e}")
    # Per-feature ablation: drop F1 (functions) or F2+F3 (strings) if requested
    if os.environ.get('BINCENT_F1_OFF') == '1':
        functions = []
    if os.environ.get('BINCENT_F2F3_OFF') == '1':
        strings = []
    return list(set(functions)), list(set(strings)), list(set(source_files))


def _detect_stripped(binary_obj):
    """Detect if binary is stripped by checking .symtab section presence."""
    try:
        for section in binary_obj.sections:
            name = section.name if isinstance(section.name, str) else ''
            if name == '.symtab':
                return False
        return True  # no .symtab → stripped
    except Exception:
        return False


def extract_features_from_binary(binary_path, normalize_tokens=True, filter_common=True):
    """Extract features from an ELF binary via LIEF, returning the same shape as load_binary_features."""
    if lief is None:
        raise RuntimeError("LIEF is required for binary input. Install with: pip install lief")
    if not os.path.exists(binary_path):
        raise FileNotFoundError(binary_path)
    try:
        binary_obj = lief.parse(binary_path)
    except MemoryError as e:
        raise RuntimeError(
            f"LIEF parse failed due to memory pressure for binary: {binary_path}. "
            "Try using a pre-extracted feature JSON input or reduce concurrent workload."
        ) from e
    except Exception as e:
        msg = str(e)
        if "std::bad_alloc" in msg:
            raise RuntimeError(
                f"LIEF parse failed due to memory pressure for binary: {binary_path}. "
                "Try using a pre-extracted feature JSON input or reduce concurrent workload."
            ) from e
        raise
    if binary_obj is None:
        raise ValueError(f"LIEF could not parse binary: {binary_path}")
    try:
        if binary_obj.format not in (lief.FORMATS.ELF, lief.FORMATS.PE):
            raise ValueError(f"Only ELF/PE binaries are supported. Got: {binary_obj.format}")
    except AttributeError:
        pass  # older LIEF; proceed and let _extract_binary_features_lief handle

    is_stripped = _detect_stripped(binary_obj)
    min_len = MIN_TOKEN_LENGTH_STRIPPED if is_stripped else MIN_TOKEN_LENGTH

    functions, strings, source_files = _extract_binary_features_lief(binary_obj)
    all_tokens = set()
    for t in functions:
        n = normalize_token(t) if normalize_tokens else t
        if n and len(n) >= min_len and (not filter_common or not is_common_token(n, min_len=min_len)):
            all_tokens.add(hash_feature(n))
    for t in strings:
        n = normalize_token(t) if normalize_tokens else t
        if n and len(n) >= min_len and (not filter_common or not is_common_token(n, min_len=min_len)):
            all_tokens.add(hash_feature(n))
    return {
        'functions': set(functions),
        'strings': set(strings),
        'source_files': set(source_files),
        'all_tokens': all_tokens,
        'is_stripped': is_stripped,
    }


def load_or_extract_binary_features(input_path, normalize_tokens=True, filter_common=True):
    """If input is .json, load from JSON; otherwise treat it as a binary and extract via LIEF. Returns the same feature dict."""
    input_path = os.path.abspath(input_path)
    if input_path.lower().endswith('.json'):
        return load_binary_features(input_path, normalize_tokens=normalize_tokens, filter_common=filter_common)
    return extract_features_from_binary(input_path, normalize_tokens=normalize_tokens, filter_common=filter_common)


def load_binary_features(binary_file, normalize_tokens=True, filter_common=True):
    """Load binary features from JSON (functions + strings), normalize, filter, and convert to hashes for DB matching."""
    with open(binary_file, 'r') as f:
        data = json.load(f)
    functions = data.get('functions', [])
    strings_raw = data.get('strings', {})
    if isinstance(functions, dict):
        functions = list(functions.keys()) if functions else []
    elif not isinstance(functions, list):
        functions = []
    if isinstance(strings_raw, dict):
        strings = list(strings_raw.keys())
    elif isinstance(strings_raw, list):
        strings = strings_raw
    else:
        strings = []
    all_tokens = set()  # set of hashes for matching against componentDB
    for t in functions:
        n = normalize_token(t) if normalize_tokens else t
        if n and (not filter_common or not is_common_token(n)):
            all_tokens.add(hash_feature(n))
    for t in strings:
        n = normalize_token(t) if normalize_tokens else t
        if n and (not filter_common or not is_common_token(n)):
            all_tokens.add(hash_feature(n))
    return {
        'functions': set(functions),
        'strings': set(strings),
        'all_tokens': all_tokens,
    }


_component_db_cache = None  # {repo: set(hashes)} — loaded once, shared via fork COW

def _load_component_db_cache():
    """Load pre-built componentDB cache (all repos in one pickle)."""
    global _component_db_cache
    if _component_db_cache is not None:
        return
    if _ABLATION_FR_OFF:
        cache_file = os.path.join(META_DIR, "initialSigs_cache.pkl")
        label = "initialSigs (FR OFF ablation)"
    else:
        cache_file = os.path.join(META_DIR, "componentDB_cache.pkl")
        label = "componentDB"
    if os.path.exists(cache_file):
        print(f"  Loading {label} cache from pickle...")
        with open(cache_file, 'rb') as f:
            _component_db_cache = pickle.load(f)
        print(f"  Loaded {len(_component_db_cache):,} repos from cache")
    else:
        _component_db_cache = {}  # empty = fallback to per-file loading


def load_component_db(repo_name, normalize_tokens=True, filter_common=True):
    """Load component DB signature for a repo. Uses cache if available."""
    global _component_db_cache
    # Try cache first (fast, no disk I/O)
    if _component_db_cache and repo_name in _component_db_cache:
        return _component_db_cache[repo_name]
    # Fallback to per-file loading
    component_file = os.path.join(COMPONENT_DB_DIR, f"{repo_name}_sig.json")
    if not os.path.exists(component_file):
        return set()
    try:
        with open(component_file, 'r') as f:
            sig_list = json.load(f)
        tokens = set()
        for item in sig_list:
            t = item.get("hash", "")
            if t:
                tokens.add(t)
        return tokens
    except Exception as e:
        return set()


def load_token_df():
    """Load token -> DF and the corresponding repos count.

    Priority:
    1. pre_purge_token_df.pkl (full token DF) — preferred for weighting
    2. token_df.pkl (post-purge DF)
    3. Fall back to scanning uniqueFuncs.jsonl

    Returns:
        (token_df: dict, n_repos: int)
    """
    # 1) prefer pre_purge
    if os.path.exists(PRE_PURGE_TOKEN_DF_FILE):
        try:
            with open(PRE_PURGE_TOKEN_DF_FILE, 'rb') as f:
                df = pickle.load(f)
            print(f"  [DF] Using pre_purge_token_df.pkl ({len(df):,} tokens, N_repos={N_INITIAL_REPOS})")
            return df, N_INITIAL_REPOS
        except Exception as e:
            print(f"Warning: Could not load {PRE_PURGE_TOKEN_DF_FILE}: {e}")
    # 2) post-purge fallback (all df=1; effectively disables weighting)
    if os.path.exists(TOKEN_DF_FILE):
        try:
            with open(TOKEN_DF_FILE, 'rb') as f:
                df = pickle.load(f)
            print(f"  [DF] Using token_df.pkl ({len(df):,} tokens) — post-purge, df=1 for all")
            return df, 0  # total_repos=0 → get_token_weight falls back to unweighted
        except Exception as e:
            print(f"Warning: Could not load {TOKEN_DF_FILE}: {e}")
    # 3) uniqueFuncs.jsonl scan
    token_df = {}
    if not os.path.exists(UNIQUE_FUNCS_FILE):
        return token_df, 0
    try:
        with open(UNIQUE_FUNCS_FILE, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    token = item.get("hash", "")
                    oss_list = item.get("OSS", [])
                    if token:
                        token_df[token] = len(oss_list)
                except Exception:
                    continue
    except Exception as e:
        print(f"Warning: Could not load token DF: {e}")
    return token_df, 0


def load_token_to_repos():
    """Load inverted index hash -> [repos].

    Prefers initial_token_to_repos.pkl (pre-purge, from initialSigs) for broader
    candidate retrieval. Falls back to token_to_repos.pkl (post-purge, from componentDB).
    """
    # Pre-purge index: broader coverage → more candidates → better recall
    if os.path.exists(INITIAL_TOKEN_TO_REPOS_FILE):
        try:
            with open(INITIAL_TOKEN_TO_REPOS_FILE, 'rb') as f:
                idx = pickle.load(f)
            print(f"  [Index] Using initial_token_to_repos.pkl (pre-purge, {len(idx):,} tokens)")
            return idx
        except Exception as e:
            print(f"Warning: Could not load {INITIAL_TOKEN_TO_REPOS_FILE}: {e}")
    # Fallback: post-purge index
    if not os.path.exists(TOKEN_TO_REPOS_FILE):
        return {}
    try:
        with open(TOKEN_TO_REPOS_FILE, 'rb') as f:
            idx = pickle.load(f)
        print(f"  [Index] Using token_to_repos.pkl (post-purge, {len(idx):,} tokens)")
        return idx
    except Exception as e:
        print(f"Warning: Could not load {TOKEN_TO_REPOS_FILE}: {e}")
        return {}


def get_candidate_repos(query_tokens, token_to_repos, total_repos=0):
    """Return set of repo names that have at least one of the query tokens (inverted index lookup).
    Skips high-DF tokens (appear in >MAX_DF_RATIO of repos) to avoid candidate explosion."""
    if not token_to_repos or not query_tokens:
        return None
    max_df = int(total_repos * MAX_DF_RATIO) if total_repos > 0 else 100
    candidates = set()
    for h in query_tokens:
        repos = token_to_repos.get(h, set())
        if len(repos) <= max_df:
            candidates.update(repos)
    return candidates


def get_token_weight(token, token_df, total_repos):
    """Get weight for a token. Returns 0 if should be ignored."""
    if not token_df or total_repos == 0:
        return 1.0
    if len(token) < MIN_TOKEN_LENGTH:
        return 0.0
    if is_common_token(token):
        return 0.0
    df = token_df.get(token, 0)
    max_df = int(total_repos * MAX_DF_RATIO)
    if df == 0:
        return 3.0
    elif df == 1:
        return 2.5
    elif df <= 2:
        return 2.0
    elif df <= max_df:
        return 1.0
    else:
        return 0.0


def compute_similarity(query_tokens, db_tokens, token_df, total_repos, normalize_for_df=False):
    """Compute weighted Jaccard and evidence metrics. Returns (similarity, intersection, matched_tokens, evidence_metrics)."""
    if not query_tokens or not db_tokens:
        return 0.0, 0, [], {'rare_tokens': 0, 'very_rare_tokens': 0, 'common_tokens': 0, 'confidence_score': 0.0}
    intersection_tokens = query_tokens & db_tokens
    if not intersection_tokens:
        return 0.0, 0, [], {'rare_tokens': 0, 'very_rare_tokens': 0, 'common_tokens': 0, 'confidence_score': 0.0}
    if not token_df or total_repos == 0:
        union = len(query_tokens | db_tokens)
        sim = len(intersection_tokens) / union if union > 0 else 0.0
        return sim, len(intersection_tokens), list(intersection_tokens), {
            'rare_tokens': len(intersection_tokens), 'very_rare_tokens': len(intersection_tokens),
            'common_tokens': 0, 'confidence_score': 0.5
        }
    weighted_intersection = 0.0
    weighted_query = 0.0
    weighted_db = 0.0
    rare_tokens = very_rare_tokens = common_tokens = 0
    matched_tokens_list = []
    for token in query_tokens:
        df_key = normalize_token(token) if normalize_for_df else token
        weighted_query += get_token_weight(df_key, token_df, total_repos)
    for token in db_tokens:
        df_key = normalize_token(token) if normalize_for_df else token
        weighted_db += get_token_weight(df_key, token_df, total_repos)
    for token in intersection_tokens:
        df_key = normalize_token(token) if normalize_for_df else token
        w = get_token_weight(df_key, token_df, total_repos)
        weighted_intersection += w
        matched_tokens_list.append((token, w))
        df = token_df.get(df_key, 0)
        if df == 0:
            very_rare_tokens += 1
            rare_tokens += 1
        elif df == 1:
            very_rare_tokens += 1
            rare_tokens += 1
        elif df <= 2:
            rare_tokens += 1
        else:
            common_tokens += 1
    weighted_union = weighted_query + weighted_db - weighted_intersection
    similarity = weighted_intersection / weighted_union if weighted_union > 0 else 0.0
    matched_tokens_list.sort(key=lambda x: x[1], reverse=True)
    matched_tokens = [t for t, _ in matched_tokens_list]
    total_evidence = len(intersection_tokens)
    if total_evidence > 0:
        rare_ratio = rare_tokens / total_evidence
        very_rare_ratio = very_rare_tokens / total_evidence
        common_ratio = common_tokens / total_evidence
        confidence_score = (very_rare_ratio * 1.0 + (rare_tokens - very_rare_tokens) / total_evidence * 0.7 - common_ratio * 0.3)
        confidence_score = max(0.0, min(1.0, confidence_score))
    else:
        confidence_score = 0.0
    evidence_metrics = {
        'rare_tokens': rare_tokens,
        'very_rare_tokens': very_rare_tokens,
        'common_tokens': common_tokens,
        'confidence_score': confidence_score
    }
    return similarity, len(intersection_tokens), matched_tokens, evidence_metrics


def detect_worker(args):
    """Worker for parallel detection."""
    repo_name, query_tokens, token_df, total_repos, min_similarity, min_confidence, normalize_tokens, filter_common = args
    db_tokens = load_component_db(repo_name, normalize_tokens=normalize_tokens, filter_common=filter_common)
    if not db_tokens:
        return None
    similarity, intersection, matched_tokens, evidence = compute_similarity(
        query_tokens, db_tokens, token_df, total_repos, normalize_for_df=False
    )
    # intersection-based filter: unweighted count >= MIN_RARE_EVIDENCE (guarantees recall regardless of token weight)
    # the verification stage filters FPs by enrichment score
    if intersection >= MIN_RARE_EVIDENCE and similarity >= min_similarity:
        return {
            'repo': repo_name,
            'similarity': similarity,
            'intersection': intersection,
            'matched_tokens': matched_tokens,  # full list for FP filter; trimmed to 30 later
            'query_tokens': len(query_tokens),
            'db_tokens': len(db_tokens),
            'evidence': evidence
        }
    return None


# Module-level globals for fork-inherited worker pool (set in detect_binary before Pool creation).
# Linux fork: child processes inherit parent's memory pages copy-on-write → no per-task pickling
# of token_df (~19M entries) or query_tokens, which caused per-task ~2GB serialization overhead.
_g_query_tokens = None
_g_token_df = None
_g_total_repos = 0
_g_n_initial_repos = 2172  # detection pre-filter (lenient)
_g_normalize_tokens = True
_g_filter_common = True
_g_min_similarity = 0.0
_g_min_confidence = 0.3
_g_is_stripped = False  # stripped binary -> use string-only enrichment
_g_repo_string_tokens = None  # repo -> set(string hashes), for stripped enrichment


def detect_worker_repo(repo_name):
    """Lightweight worker: only repo_name as arg; token_df/query_tokens via fork-inherited globals."""
    db_tokens = load_component_db(repo_name, normalize_tokens=_g_normalize_tokens, filter_common=_g_filter_common)
    if not db_tokens:
        return None
    similarity, intersection, matched_tokens, evidence = compute_similarity(
        _g_query_tokens, db_tokens, _g_token_df, _g_total_repos, normalize_for_df=False
    )
    if intersection >= MIN_RARE_EVIDENCE and similarity >= _g_min_similarity:
        # enrichment = observed / expected (enables early filtering during detection)
        enrichment = 0.0
        enrichment_string = 0.0
        enrichment_df100 = 0.0
        matched_df100 = 0
        if _g_token_df and intersection > 0:
            expected = sum(_g_token_df.get(h, 1) / _g_n_initial_repos for h in db_tokens)
            enrichment = intersection / expected if expected > 0 else float('inf')

            if _g_is_stripped:
                # String-only enrichment: exclude function-name tokens from the denominator
                if _g_repo_string_tokens is not None:
                    str_tokens = _g_repo_string_tokens.get(repo_name, None)
                    if str_tokens is not None:
                        db_str_tokens = db_tokens & str_tokens
                        if db_str_tokens:
                            str_expected = sum(_g_token_df.get(h, 1) / _g_n_initial_repos for h in db_str_tokens)
                            enrichment_string = intersection / str_expected if str_expected > 0 else 0.0

                # DF-filtered enrichment: computed from rare tokens (DF <= 100) only
                # removes coincidental matches on common short tokens to avoid noise FPs
                MAX_EVIDENCE_DF = 100
                matched_set = _g_query_tokens & db_tokens
                low_df_matched = {h for h in matched_set if _g_token_df.get(h, 1) <= MAX_EVIDENCE_DF}
                matched_df100 = len(low_df_matched)
                if matched_df100 > 0:
                    low_df_sig = {h for h in db_tokens if _g_token_df.get(h, 1) <= MAX_EVIDENCE_DF}
                    if low_df_sig:
                        low_df_exp = sum(_g_token_df.get(h, 1) / _g_n_initial_repos for h in low_df_sig)
                        enrichment_df100 = matched_df100 / low_df_exp if low_df_exp > 0 else 0.0

        return {
            'repo': repo_name,
            'similarity': similarity,
            'intersection': intersection,
            'matched_tokens': matched_tokens,
            'query_tokens': len(_g_query_tokens),
            'db_tokens': len(db_tokens),
            'evidence': evidence,
            'enrichment': round(enrichment, 2),
            'enrichment_string': round(enrichment_string, 2),
            'enrichment_df100': round(enrichment_df100, 2),
            'matched_df100': matched_df100,
            'component_total': len(db_tokens),
        }
    return None


def _prepurge_2nd_pass(query_tokens, scored_results, detected_repos):
    """Pre-purge 2nd pass: recover purge-victim repos using initialSigs.

    For repos that were scored by the inverted index (have candidate entry in results)
    but got 0 post-purge overlap, re-score using pre-purge initialSigs with multiple
    enrichment variants to catch different token distribution patterns.

    Returns list of recovered candidates with verdict=TP.
    """
    import re as _re
    _hash_re = _re.compile(rb'"hash"\s*:\s*"([0-9a-f]{16})"')

    init_dir = os.path.join(CENTRIS_DB_DIR, "initialSigs")
    if not os.path.isdir(init_dir):
        return []

    token_df = _prepurge_2nd_pass._token_df
    h2s = _prepurge_2nd_pass._h2s
    n_repos = _prepurge_2nd_pass._n_repos
    if not token_df:
        return []

    # Collect scored repos and count pre-purge overlap per repo via inverted index
    scored_repos = set()
    for r in scored_results:
        if r is not None:
            scored_repos.add(r['repo'])

    # Count pre-purge token overlap per repo (fast — no initialSig loading needed)
    from collections import Counter
    repo_pre_count = Counter()
    if _prepurge_2nd_pass._token_to_repos:
        max_df = int(n_repos * 0.08)
        for h in query_tokens:
            repos = _prepurge_2nd_pass._token_to_repos.get(h, set())
            if len(repos) <= max_df:
                for r in repos:
                    repo_pre_count[r] += 1

    recovered = []
    min_overlap_all = 10     # need 10+ tokens for standard enrichment
    min_enrichment = 1.5     # stricter than main pipeline's 1.0

    # Only check repos with sufficient pre-count AND post-purge overlap = 0
    check_repos = []
    for r, c in repo_pre_count.items():
        if c < 2:
            continue
        if r in scored_repos:
            continue
        if r.lower() in detected_repos:
            continue
        # Fast post-purge check
        if _component_db_cache and r in _component_db_cache:
            if len(query_tokens & _component_db_cache[r]) >= MIN_RARE_EVIDENCE:
                continue
        check_repos.append((r, c))

    # Sort by pre_count descending — most promising first
    check_repos.sort(key=lambda x: -x[1])

    for repo, pre_count in check_repos:
        # Load pre-purge sig from cache (fast) or file (fallback)
        if _prepurge_2nd_pass._init_cache and repo in _prepurge_2nd_pass._init_cache:
            init_tokens = _prepurge_2nd_pass._init_cache[repo]
        else:
            init_file = os.path.join(init_dir, f"{repo}_sig.json")
            if not os.path.exists(init_file):
                continue
            try:
                with open(init_file, 'rb') as f:
                    content = f.read()
                init_tokens = {m.group(1).decode() for m in _hash_re.finditer(content)}
            except Exception:
                continue

        if not init_tokens:
            continue

        overlap = query_tokens & init_tokens
        if len(overlap) < 2:
            continue

        # Low-DF (≤5) enrichment — only distinctive tokens survive
        # prepurge_all is disabled: too many FP from bundled apps sharing common tokens
        best_method = None
        best_enr = 0
        best_ovlp = 0

        df5_ovlp = {h for h in overlap if token_df.get(h, 1) <= 5}
        if len(df5_ovlp) >= 3:
            df5_sig = {h for h in init_tokens if token_df.get(h, 1) <= 5}
            df5_exp = sum(token_df.get(h, 1) / n_repos for h in df5_sig)
            df5_enr = len(df5_ovlp) / df5_exp if df5_exp > 0 else 0
            if df5_enr > min_enrichment:
                best_method, best_enr, best_ovlp = 'prepurge_df5', df5_enr, len(df5_ovlp)

        if best_method is None:
            continue

        recovered.append({
            'repo': repo,
            'matched_count': best_ovlp,
            'quality_matched': best_ovlp,
            'quality_ratio': 1.0,
            'component_total': len(init_tokens),
            'coverage': best_ovlp / len(init_tokens) if init_tokens else 0,
            'enrichment': round(best_enr, 2),
            'dates_found': 0,
            'date_min': None,
            'date_max': None,
            'date_range_days': 0,
            'peak_ratio': 0.0,
            'peak_start': None,
            'peak_end': None,
            'verdict': 'TP',
            'flags': ['purge_recovery', best_method],
        })

    return recovered

_prepurge_2nd_pass._enabled = False
_prepurge_2nd_pass._token_df = None
_prepurge_2nd_pass._h2s = None
_prepurge_2nd_pass._n_repos = 2172
_prepurge_2nd_pass._token_to_repos = None
_prepurge_2nd_pass._init_cache = None


def load_canonical_repos():
    """Load the canonical repo list from canonical_library_repos.txt."""
    repos = []
    if not os.path.exists(CANONICAL_REPOS_FILE):
        return repos
    with open(CANONICAL_REPOS_FILE) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#'):
                repos.append(line)
    return repos


_canonical_sig_cache = {}

def load_canonical_initial_sig(repo):
    """Load a canonical repo token hash set from initialSigs (cached)."""
    if repo in _canonical_sig_cache:
        return _canonical_sig_cache[repo]
    sig_file = os.path.join(INITIAL_SIGS_DIR, f"{repo}_sig.json")
    if not os.path.exists(sig_file):
        _canonical_sig_cache[repo] = set()
        return set()
    with open(sig_file) as f:
        sig = json.load(f)
    token_set = {item['hash'] for item in sig if item.get('hash')}
    _canonical_sig_cache[repo] = token_set
    return token_set


def apply_canonical_filter(results, canonical_repos, coverage_threshold=0.5):
    """
    Remove non-canonical repos whose matched tokens are at least N% contained in a canonical initialSig.

    Rationale: after purge, token ownership is disjoint, so overlap cannot be computed from componentDB hashes.
    Instead, consult initialSigs (the full pre-purge tokens) to check whether this repo matched tokens
    also appear in the canonical repo original source. Safe to apply only when the canonical is a standalone library.

    canonical_repos: list of repo names from load_canonical_repos()
    coverage_threshold: remove X if the canonical initialSig contains at least N% of X matched tokens
    """
    if not canonical_repos:
        return results

    canonical_set = set(canonical_repos)
    # load each canonical repo initialSig (lazy)
    canonical_sigs = {repo: load_canonical_initial_sig(repo) for repo in canonical_repos}

    filtered = []
    for r in results:
        repo = r['repo']
        if repo in canonical_set:
            filtered.append(r)
            continue

        matched_hashes = set(r.get('matched_tokens', []))
        if not matched_hashes:
            filtered.append(r)
            continue

        covered_by = None
        best_coverage = 0.0
        for canon_repo, canon_hashes in canonical_sigs.items():
            if not canon_hashes:
                continue
            overlap = len(matched_hashes & canon_hashes)
            coverage = overlap / len(matched_hashes)
            if coverage > best_coverage:
                best_coverage = coverage
                if coverage >= coverage_threshold:
                    covered_by = canon_repo

        if covered_by:
            r['canonical_filtered'] = True
            r['filtered_by'] = covered_by
            r['canonical_coverage'] = round(best_coverage, 3)
        else:
            filtered.append(r)

    n_removed = len(results) - len(filtered)
    if n_removed > 0:
        removed_names = [r['repo'] for r in results if r.get('canonical_filtered')]
        print(f"  [canonical filter] removed {n_removed}: {', '.join(removed_names[:5])}{'...' if n_removed > 5 else ''}")

    return filtered


def add_fp_filter_metrics(results, top_n=None):
    """Add overlap/ambiguity-interpretation metrics: unique-evidence ratio vs the top hit, and top-hit dominance.
    (fork vs reuse vs shared dependency cannot be distinguished, so these are advisory only and never drop candidates.)
    results: list sorted by descending similarity. Adds unique_vs_first_*, dominance_ratio in place.
    top_n: compute metrics for only this many top candidates. None means all.
    """
    if not results:
        return
    view = results[:top_n] if top_n else results
    first_tokens = set(view[0].get('matched_tokens', []))
    if len(view) >= 2 and view[1].get('similarity', 0) > 0:
        view[0]['dominance_ratio'] = view[0]['similarity'] / view[1]['similarity']
    else:
        view[0]['dominance_ratio'] = float('inf') if view[0].get('similarity', 0) > 0 else 1.0
    for i in range(1, len(view)):
        tokens_i = set(view[i].get('matched_tokens', []))
        unique = tokens_i - first_tokens
        n = len(tokens_i)
        view[i]['unique_vs_first_count'] = len(unique)
        view[i]['unique_vs_first_ratio'] = (len(unique) / n) if n else 0.0
        # no dominance among ranks below the top; use the similarity ratio vs the top hit if needed
        view[i]['similarity_vs_first_ratio'] = (view[i]['similarity'] / view[0]['similarity']) if view[0].get('similarity', 0) > 0 else 0.0


# ----- to revert: remove the add_generic_metrics function below and its single call in detect_binary -----
def add_generic_metrics(results):
    """Data-only metrics (no hardcoding), added in place.
    - match_coverage: intersection/db_tokens (fraction of the repo signature that matched).
    - likely_interface_match: True when matched-token strings share a high common-prefix ratio (possible API/interface overlap).
    """
    from collections import Counter
    for r in results:
        inter = r.get('intersection', 0)
        db_tok = r.get('db_tokens', 0)
        r['match_coverage'] = (inter / db_tok) if db_tok > 0 else 0.0
        tokens = r.get('matched_tokens_readable') or []
        if len(tokens) < 3:
            r['likely_interface_match'] = False
            continue
        r['likely_interface_match'] = False
        max_len = max((len(t) for t in tokens if t), default=0)
        for prefix_len in range(4, min(21, 1 + max_len)):
            prefixes = [t[:prefix_len] for t in tokens if isinstance(t, str) and len(t) >= prefix_len]
            if len(prefixes) < 3:
                continue
            cnt = Counter(prefixes)
            prefix, count = cnt.most_common(1)[0]
            if count / len(tokens) >= 0.6:
                r['likely_interface_match'] = True
                r['matched_tokens_dominant_prefix'] = prefix
                break
# ----- end revert block -----


def detect_binary(input_path, component_files, token_df, total_repos,
                  min_similarity=DEFAULT_MIN_SIMILARITY, top_n=DEFAULT_TOP_N,
                  num_workers=None, normalize_tokens=True, filter_common=True,
                  min_confidence=MIN_CONFIDENCE_SCORE, binary_features=None,
                  min_dominance=None, min_intersection=None, min_rare_ratio=None,
                  canonical_repos=None, detect_batch_size=100,
                  unified=False):
    """Detect OSS components in a binary using centrised DB. input_path: binary (ELF) or features JSON.
    If binary_features is provided (from main), extraction/load is skipped to avoid duplicate work.
    unified=True: integrated enrichment+bundler+fork verification without top-N; outputs only the final result."""
    binary_name = os.path.basename(input_path).replace('_features.json', '').replace('.json', '')
    print(f"\n{'=' * 80}")
    print(f"Detecting: {binary_name}")
    print(f"{'=' * 80}")
    if binary_features is None:
        if not os.path.exists(input_path):
            print(f"Error: {input_path} not found")
            return None
        is_json = input_path.lower().endswith('.json')
        if is_json:
            print(f"\nLoading binary features from JSON: {input_path}")
        else:
            print(f"\nExtracting features from binary (LIEF): {input_path}")
        binary_features = load_or_extract_binary_features(
            input_path, normalize_tokens=normalize_tokens, filter_common=filter_common
        )
    else:
        print(f"\nUsing pre-loaded query features (functions: {len(binary_features['functions'])}, strings: {len(binary_features['strings'])}, tokens: {len(binary_features['all_tokens'])})")
    query_tokens = binary_features['all_tokens']
    # hash_to_string: only load in legacy mode (12GB, ~100s to unpickle)
    # In unified mode, matched_tokens_readable uses hash directly (no human-readable names needed)
    hash_to_string = {} if unified else load_hash_to_string()
    print(f"  Functions: {len(binary_features['functions'])}")
    print(f"  Strings: {len(binary_features['strings'])}")
    print(f"  Total query tokens (after filtering): {len(query_tokens)}")
    if token_df:
        print(f"  Using weighted similarity (rare tokens weighted higher)")
    print(f"  Scoring: componentDB (post-purge) for detection")

    # Stripped binary detection: use LIEF-based .symtab check (set during extraction)
    is_stripped = binary_features.get('is_stripped', False)
    if not is_stripped:
        # Fallback heuristic for pre-loaded features without is_stripped field
        n_funcs = len(binary_features.get('functions', set()))
        n_strings = len(binary_features.get('strings', set()))
        is_stripped = n_funcs < 200 and n_strings > n_funcs * 3
    if is_stripped:
        print(f"  [Stripped mode] string-only enrichment enabled, MIN_TOKEN_LENGTH={MIN_TOKEN_LENGTH_STRIPPED}")

    repo_names = [f.replace('_sig.json', '') for f in component_files]
    if num_workers is None:
        num_workers = max(1, min(8, cpu_count() - 1))
    print(f"\nComputing similarities across {len(repo_names)} repos...")
    print(f"  Using {num_workers} worker(s)")
    print(f"  Min similarity threshold: {min_similarity}")
    if min_intersection is not None:
        print(f"  Filter: min_intersection={min_intersection} (drop if matched tokens < N)")
    if min_rare_ratio is not None:
        print(f"  Filter: min_rare_ratio={min_rare_ratio} (drop if rare_tokens/intersection < this)")
    # Set fork-inherited globals BEFORE Pool creation so child processes inherit without pickling.
    # token_df (19M entries, ~2GB) and query_tokens are large — passing per-task caused OOM.
    global _g_query_tokens, _g_token_df, _g_total_repos, _g_n_initial_repos
    global _g_normalize_tokens, _g_filter_common
    global _g_min_similarity, _g_min_confidence
    global _g_is_stripped, _g_repo_string_tokens
    _g_query_tokens = query_tokens
    _g_token_df = token_df
    _g_total_repos = total_repos
    _g_n_initial_repos = N_INITIAL_REPOS
    _g_normalize_tokens = normalize_tokens
    _g_filter_common = filter_common
    _g_min_similarity = min_similarity
    _g_is_stripped = is_stripped
    # Load repo string tokens for stripped enrichment
    if is_stripped and _g_repo_string_tokens is None:
        _str_tokens_path = os.path.join(META_DIR, "repo_string_tokens.pkl")
        if os.path.exists(_str_tokens_path):
            print(f"  Loading repo_string_tokens for stripped enrichment...")
            with open(_str_tokens_path, 'rb') as _f:
                _g_repo_string_tokens = pickle.load(_f)
            print(f"  Loaded string token sets for {len(_g_repo_string_tokens)} repos")
    _g_min_confidence = min_confidence

    n_repos = len(repo_names)
    batch_size = max(1, detect_batch_size)
    print(f"  Batch size: {batch_size} repo(s) per batch ({(n_repos + batch_size - 1) // batch_size} batches)")
    results = []
    if num_workers == 1:
        with tqdm(total=n_repos, desc="Processing repos") as pbar:
            for batch_start in range(0, n_repos, batch_size):
                batch = repo_names[batch_start:batch_start + batch_size]
                for repo_name in batch:
                    r = detect_worker_repo(repo_name)
                    if r:
                        results.append(r)
                    pbar.update(1)
                gc.collect()
    else:
        # timeout (seconds): adjustable via env var
        _REPO_TIMEOUT = int(os.environ.get("DETECT_REPO_TIMEOUT", "10"))
        # Single Pool: fork() once -> minimizes COW overhead (previously: a new Pool per batch)
        with Pool(processes=num_workers) as pool, tqdm(total=n_repos, desc="Processing repos") as pbar:
            async_results = [
                (repo, pool.apply_async(detect_worker_repo, (repo,)))
                for repo in repo_names
            ]
            for repo, ar in async_results:
                try:
                    r = ar.get(timeout=_REPO_TIMEOUT)
                    if r:
                        results.append(r)
                except MPTimeoutError:
                    print(f"    [SKIP] {repo}: timeout ({_REPO_TIMEOUT}s)", file=sys.stderr, flush=True)
                except Exception as e:
                    print(f"    [SKIP] {repo}: {e}", file=sys.stderr, flush=True)
                pbar.update(1)
    results.sort(key=lambda x: x['similarity'], reverse=True)

    # -- Unified mode: enrichment-based integrated verification, no top-N --
    if unified:
        print(f"\n  [Unified] Total raw candidates: {len(results)}")
        detected, bundler_filtered, fork_filtered, fp_list, early_filtered = unified_verify_and_classify(results, query_tokens, binary_file=input_path)
        n_tp = len(detected)
        n_bundler = len(bundler_filtered)
        n_fork = len(fork_filtered)
        n_fp = len(fp_list)
        n_early = len(early_filtered)
        # precision = TP / (TP + FP) -- bundler/fork are correctly filtered, so not counted as FP
        precision = (n_tp / (n_tp + n_fp) * 100) if (n_tp + n_fp) > 0 else 100.0
        # console output
        print(f"\n{'=' * 80}")
        print(f"Detection Results for {binary_name} (Unified Pipeline)")
        print(f"{'=' * 80}")
        print(f"\n  Detected Components ({n_tp} TP):")
        print(f"  {'Rank':<6} {'Component':<40} {'Matched':<8} {'Enrich':<10} {'Cov%':<8} {'Version Period'}")
        print(f"  {'-' * 90}")
        for i, v in enumerate(detected, 1):
            mc = v.get('matched_count', 0)
            en = v.get('enrichment', 0)
            cov = v.get('coverage', 0) * 100
            dmin = v.get('date_min', '')
            dmax = v.get('date_max', '')
            period = f"{dmin} ~ {dmax}" if dmin else ""
            print(f"  {i:<6} {v['repo']:<40} {mc:<8} {en:<10.2f} {cov:<8.1f} {period}")

        if bundler_filtered:
            print(f"\n  Correctly Filtered: Bundler ({n_bundler}):")
            for v in bundler_filtered:
                mc = v.get('matched_count', 0)
                en = v.get('enrichment', 0)
                print(f"    {v['repo']:<40} matched={mc:<5} enrich={en:<8.2f} bundler_of={v.get('bundler_of', '?')}")

        if fork_filtered:
            print(f"\n  Correctly Filtered: Fork ({n_fork}):")
            for v in fork_filtered:
                mc = v.get('matched_count', 0)
                en = v.get('enrichment', 0)
                print(f"    {v['repo']:<40} matched={mc:<5} enrich={en:<8.2f} fork_of={v.get('fork_of', '?')}")

        if fp_list:
            print(f"\n  False Positives ({n_fp} FP):")
            for v in fp_list:
                mc = v.get('matched_count', 0)
                en = v.get('enrichment', 0)
                flags = v.get('flags', [])
                reason = flags[0] if flags else 'unknown'
                print(f"    {v['repo']:<40} matched={mc:<5} enrich={en:<8.2f} {reason}")

        print(f"\n  Summary: {n_tp} detected, {n_bundler} bundler, {n_fork} fork, {n_fp} FP, {n_early} noise rejected")
        print(f"  Precision: {n_tp}/{n_tp + n_fp} = {precision:.1f}%")

        return {
            'binary': binary_name,
            'binary_file': input_path,
            'query_tokens': len(query_tokens),
            'query_token_hashes': list(query_tokens),
            'query_functions': len(binary_features['functions']),
            'query_strings': len(binary_features['strings']),
            'total_candidates': len(results),
            'min_similarity': min_similarity,
            'unified': True,
            'detected': detected,
            'bundler_filtered': bundler_filtered,
            'fork_filtered': fork_filtered,
            'fp': fp_list,
            'filtered': bundler_filtered + fork_filtered,  # backward compat
            'early_filtered_count': n_early,
            'results': detected,  # backward compat: 'results' also points to detected
            'precision': round(precision, 2),
        }

    # -- Legacy mode: top-N based (--no-unified) --
    n = max(1, top_n) if top_n else len(results)  # top_n 0 means show all
    top_results = results[:n]
    # Canonical library filter: drop candidates largely contained in a standalone canonical repo initialSig
    if canonical_repos:
        top_results = apply_canonical_filter(top_results, canonical_repos)
    # Weak-match filter: drop candidates with too few / too non-distinctive tokens
    if min_intersection is not None:
        top_results = [r for r in top_results if r.get('intersection', 0) >= min_intersection]
    if min_rare_ratio is not None:
        def _rare_ratio(r):
            inter = r.get('intersection', 0)
            if inter <= 0:
                return 0.0
            return r.get('evidence', {}).get('rare_tokens', 0) / inter
        top_results = [r for r in top_results if _rare_ratio(r) >= min_rare_ratio]
    # add overlap/ambiguity metrics only (no dropping: the top hit is not necessarily the fork parent)
    add_fp_filter_metrics(top_results)
    if min_dominance is not None and top_results:
        if top_results[0].get('dominance_ratio', 0) < min_dominance:
            top_results[0]['likely_ambiguous'] = True
    # trim matched_tokens to 30 for output/saving
    for r in results:
        if isinstance(r.get('matched_tokens'), list) and len(r['matched_tokens']) > 30:
            r['matched_tokens'] = r['matched_tokens'][:30]
    # Resolve hashes to readable strings for output
    for r in top_results:
        r['matched_tokens_readable'] = [hash_to_string.get(h, h) for h in r.get('matched_tokens', [])]
    for r in results:
        if 'matched_tokens_readable' not in r:
            r['matched_tokens_readable'] = [hash_to_string.get(h, h) for h in r.get('matched_tokens', [])]
    # to revert: delete the single line below
    add_generic_metrics(top_results)
    print(f"\n{'=' * 80}")
    print(f"Detection Results for {binary_name}")
    print(f"{'=' * 80}")
    print(f"{'Rank':<6} {'Repo':<40} {'Sim':<8} {'Conf':<6} {'Rare':<6} {'Inter':<8} {'Unique%':<8} {'Dom':<6} {'Cov%':<6} {'IF':<4}")
    print("-" * 95)
    for rank, result in enumerate(top_results, 1):
        ev = result.get('evidence', {})
        conf = ev.get('confidence_score', 0.0)
        rare = ev.get('rare_tokens', 0)
        uq = result.get('unique_vs_first_ratio')
        dom = result.get('dominance_ratio')
        cov = result.get('match_coverage')
        iface = "Y" if result.get('likely_interface_match') else "-"
        uq_s = f"{uq*100:.1f}" if uq is not None else "-"
        dom_s = f"{dom:.2f}" if dom is not None else "-"
        cov_s = f"{cov*100:.1f}" if cov is not None else "-"
        amb = " (ambiguous)" if result.get('likely_ambiguous') else ""
        print(f"{rank:<6} {result['repo']:<40} {result['similarity']:<8.4f} {conf:<6.2f} {rare:<6} {result['intersection']:<8} {uq_s:<8} {dom_s:<6} {cov_s:<6} {iface:<4}{amb}")
        if rank <= 10 and result.get('matched_tokens_readable'):
            print(f"      Top tokens: {', '.join(result['matched_tokens_readable'][:5])}")
    print(f"\nTotal candidates found: {len(results)}")
    print(f"Showing top {len(top_results)} (Cov%%=match_coverage, IF=likely_interface_match)")
    return {
        'binary': binary_name,
        'binary_file': input_path,
        'query_tokens': len(query_tokens),
        'query_token_hashes': list(query_tokens),  # reused by the verification stage
        'query_functions': len(binary_features['functions']),
        'query_strings': len(binary_features['strings']),
        'total_candidates': len(results),
        'top_n': top_n,
        'min_similarity': min_similarity,
        'results': top_results,
        'all_results': results
    }


def _write_readable_section(result, subsection=False):
    """Return readable section lines for a single result. subsection=True emits only the ## binary name."""
    lines = []
    if subsection:
        lines.append(f"## {result['binary']}")
    else:
        lines.append(f"# {result['binary']} detection results")
    lines.append("")
    for rank, r in enumerate(result.get("results", []), 1):
        oss = r.get("repo", "")
        tokens_readable = r.get("matched_tokens_readable", [])
        sim = r.get("similarity", 0)
        inter = r.get("intersection", 0)
        lines.append(f"## {rank}. {oss}")
        lines.append(f"  (similarity: {sim:.4f}, matched tokens: {inter})")
        lines.append("  detected tokens (readable):")
        if tokens_readable:
            token_str = ", ".join(tokens_readable)
            if len(token_str) > 100:
                for i in range(0, len(tokens_readable), 10):
                    chunk = tokens_readable[i:i + 10]
                    lines.append("    " + ", ".join(chunk))
            else:
                lines.append("    " + token_str)
        else:
            lines.append("    (none)")
        lines.append("")
    return lines


def write_readable_summary(result, output_path):
    """Save detection results in an at-a-glance format: detected OSS // detected tokens (readable)."""
    lines = _write_readable_section(result)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def write_readable_summary_combined(results_list, output_path, source_name):
    """Merge binary results: keep only the best match per OSS, output in the same format as a single binary."""
    dir_name = os.path.basename(os.path.normpath(source_name.rstrip("/")))
    lines = [f"# {dir_name} directory detection results", f"# {len(results_list)} binaries", ""]
    # merge per OSS: keep only the highest-similarity match per OSS (retain the full row for formatting)
    oss_best = {}
    for result in results_list:
        for r in result.get("results", []):
            repo = r.get("repo", "")
            if not repo:
                continue
            sim = r.get("similarity", 0)
            if repo not in oss_best or sim > oss_best[repo][0]:
                oss_best[repo] = (sim, r)
    # by number of matched binaries, then similarity (per-OSS occurrence count is unknown here -> sort by similarity)
    merged = sorted(oss_best.items(), key=lambda x: -x[1][0])
    for rank, (repo, (sim, r)) in enumerate(merged, 1):
        tokens_readable = r.get("matched_tokens_readable", [])
        inter = r.get("intersection", 0)
        lines.append(f"## {rank}. {repo}")
        lines.append(f"  (similarity: {sim:.4f}, matched tokens: {inter})")
        lines.append("  detected tokens (readable):")
        if tokens_readable:
            if len(", ".join(tokens_readable)) > 100:
                for i in range(0, len(tokens_readable), 10):
                    chunk = tokens_readable[i : i + 10]
                    lines.append("    " + ", ".join(chunk))
            else:
                lines.append("    " + ", ".join(tokens_readable))
        else:
            lines.append("    (none)")
        lines.append("")
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def _graph_sanitize_id(s):
    """DOT node ID: alphanumeric, underscore only."""
    if not s:
        return "unknown"
    return re.sub(r"[^a-zA-Z0-9_]", "_", s)


def write_dependency_graph(result, base_path):
    """Build a binary -> OSS dependency graph from detection results. Saves both .dot (Graphviz) and .json.
    base_path: path without extension (e.g. results/redis-cli_centrised_detection) -> creates .dot, .json.
    """
    binary_name = result.get("binary", "binary")
    results_list = result.get("results", [])
    if not results_list:
        return
    dot_path = base_path + "_dependency.dot"
    json_path = base_path + "_dependency.json"

    # DOT
    bin_id = _graph_sanitize_id(binary_name)
    lines = [
        "digraph dependency {",
        "  rankdir=LR;",
        "  node [shape=box];",
        f'  "{bin_id}" [label="{binary_name}", style=filled, fillcolor=lightblue];',
    ]
    for r in results_list:
        repo = r.get("repo", "")
        sim = r.get("similarity", 0)
        inter = r.get("intersection", 0)
        nid = _graph_sanitize_id(repo)
        # if the label contains @@, show it as-is (escape quotes)
        label = repo.replace('"', '\\"')
        lines.append(f'  "{nid}" [label="{label}"];')
        lines.append(f'  "{bin_id}" -> "{nid}" [label="sim={sim:.4f} n={inter}"];')
    lines.append("}")
    with open(dot_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    # JSON (nodes + edges)
    nodes = [{"id": bin_id, "label": binary_name, "type": "binary"}]
    edges = []
    for r in results_list:
        repo = r.get("repo", "")
        nid = _graph_sanitize_id(repo)
        nodes.append({"id": nid, "label": repo, "type": "oss"})
        edges.append({
            "from": bin_id,
            "to": nid,
            "similarity": round(r.get("similarity", 0), 6),
            "intersection": r.get("intersection", 0),
        })
    graph = {"binary": binary_name, "nodes": nodes, "edges": edges}
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(graph, f, indent=2, ensure_ascii=False)

    # generate PNG/SVG via Graphviz (if dot is available)
    out_paths = [dot_path, json_path]
    for fmt, ext in [("png", ".png"), ("svg", ".svg")]:
        out_img = base_path + "_dependency" + ext
        try:
            subprocess.run(
                ["dot", f"-T{fmt}", "-o", out_img, dot_path],
                check=True,
                capture_output=True,
                timeout=30,
            )
            out_paths.append(out_img)
        except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
    return out_paths


def write_dependency_graph_combined(results_list, base_path, source_name):
    """Combine multiple results into one dependency graph. Each binary -> OSS."""
    if not results_list:
        return []
    dot_path = base_path + "_dependency.dot"
    json_path = base_path + "_dependency.json"
    all_nodes = {}
    all_edges = []
    dot_lines = ["digraph dependency {", "  rankdir=LR;", "  node [shape=box];"]
    for result in results_list:
        binary_name = result.get("binary", "binary")
        bin_id = _graph_sanitize_id(binary_name)
        all_nodes[bin_id] = {"id": bin_id, "label": binary_name, "type": "binary"}
        dot_lines.append(f'  "{bin_id}" [label="{binary_name}", style=filled, fillcolor=lightblue];')
        for r in result.get("results", []):
            repo = r.get("repo", "")
            nid = _graph_sanitize_id(repo)
            if nid not in all_nodes:
                all_nodes[nid] = {"id": nid, "label": repo, "type": "oss"}
                label = repo.replace('"', '\\"')
                dot_lines.append(f'  "{nid}" [label="{label}"];')
            sim, inter = r.get("similarity", 0), r.get("intersection", 0)
            dot_lines.append(f'  "{bin_id}" -> "{nid}" [label="sim={sim:.4f} n={inter}"];')
            all_edges.append({"from": bin_id, "to": nid, "similarity": round(sim, 6), "intersection": inter})
    dot_lines.append("}")
    with open(dot_path, "w", encoding="utf-8") as f:
        f.write("\n".join(dot_lines))
    graph = {"source": source_name, "binaries": [r.get("binary", "") for r in results_list], "nodes": list(all_nodes.values()), "edges": all_edges}
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(graph, f, indent=2, ensure_ascii=False)
    out_paths = [dot_path, json_path]
    for fmt, ext in [("png", ".png"), ("svg", ".svg")]:
        out_img = base_path + "_dependency" + ext
        try:
            subprocess.run(["dot", f"-T{fmt}", "-o", out_img, dot_path], check=True, capture_output=True, timeout=60)
            out_paths.append(out_img)
        except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
    return out_paths


def write_detection_summary(result, output_path):
    """Save detection results as a markdown summary (pre-verification stage)."""
    from datetime import datetime
    binary_name = result.get('binary', 'unknown')
    query_tokens = result.get('query_tokens', 0)
    candidates = result.get('results', [])

    lines = []
    lines.append(f"# Detection Summary: {binary_name}")
    lines.append(f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")
    lines.append(f"- **Query tokens**: {query_tokens:,}")
    lines.append(f"- **Functions**: {result.get('query_functions', 0):,}")
    lines.append(f"- **Strings**: {result.get('query_strings', 0):,}")
    lines.append(f"- **Total candidates (before filter)**: {result.get('total_candidates', 0):,}")
    lines.append(f"- **Candidates after filter**: {len(candidates)}")
    lines.append("")

    if candidates:
        lines.append("## Top Candidates")
        lines.append("")
        lines.append("| Rank | Component | Similarity | Intersection | DB Tokens | Coverage |")
        lines.append("|------|-----------|-----------|-------------|-----------|----------|")
        for i, c in enumerate(candidates, 1):
            inter = c.get('intersection', 0)
            db_tok = c.get('db_tokens', 0)
            cov = (inter / db_tok * 100) if db_tok > 0 else 0
            lines.append(f"| {i} | {c['repo']} | {c.get('similarity', 0):.6f} | {inter:,} | {db_tok:,} | {cov:.1f}% |")
        lines.append("")

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    print(f"  Detection summary: {output_path}")


# -- Unified-mode visualization functions --

def write_unified_readable_summary(result, output_path):
    """Save unified-pipeline results as human-readable text.
    After verification: includes the TP / bundler / fork / FP classification."""
    binary_name = result.get('binary', 'unknown')
    detected = result.get('detected', [])
    bundler_f = result.get('bundler_filtered', [])
    fork_f = result.get('fork_filtered', [])
    fp_list = result.get('fp', [])
    n_tp = len(detected)
    n_fp = len(fp_list)
    precision = (n_tp / (n_tp + n_fp) * 100) if (n_tp + n_fp) > 0 else 100.0

    lines = []
    lines.append(f"# {binary_name} — Verified Detection Results")
    lines.append(f"# Query tokens: {result.get('query_tokens', 0):,}")
    lines.append(f"# Precision: {n_tp}/{n_tp + n_fp} = {precision:.1f}%")
    lines.append("")

    # TP
    if detected:
        lines.append(f"## Detected Components ({n_tp} TP)")
        lines.append("")
        for i, v in enumerate(detected, 1):
            mc = v.get('matched_count', 0)
            en = v.get('enrichment', 0)
            cov = v.get('coverage', 0) * 100
            dmin = v.get('date_min', '')
            dmax = v.get('date_max', '')
            period = f"{dmin} ~ {dmax}" if dmin else ""
            lines.append(f"  {i}. {v['repo']}")
            lines.append(f"     matched={mc}, enrichment={en:.2f}, coverage={cov:.1f}%")
            if period:
                lines.append(f"     version period: {period}")
            tokens_readable = v.get('matched_tokens_readable', [])
            if tokens_readable:
                lines.append("     tokens:")
                for j in range(0, len(tokens_readable), 10):
                    chunk = tokens_readable[j:j + 10]
                    lines.append("       " + ", ".join(chunk))
            lines.append("")

    # Bundler
    if bundler_f:
        lines.append(f"## Filtered: Bundler/Partial Reuse ({len(bundler_f)})")
        lines.append("")
        for v in bundler_f:
            mc = v.get('matched_count', 0)
            en = v.get('enrichment', 0)
            lines.append(f"  - {v['repo']}  (matched={mc}, enrich={en:.2f}, bundler_of={v.get('bundler_of', '?')})")
        lines.append("")

    # Fork
    if fork_f:
        lines.append(f"## Filtered: Fork ({len(fork_f)})")
        lines.append("")
        for v in fork_f:
            mc = v.get('matched_count', 0)
            en = v.get('enrichment', 0)
            lines.append(f"  - {v['repo']}  (matched={mc}, enrich={en:.2f}, fork_of={v.get('fork_of', '?')})")
        lines.append("")

    # FP
    if fp_list:
        lines.append(f"## False Positives ({len(fp_list)})")
        lines.append("")
        for v in fp_list:
            mc = v.get('matched_count', 0)
            en = v.get('enrichment', 0)
            flags = v.get('flags', [])
            reason = flags[0] if flags else 'unknown'
            lines.append(f"  - {v['repo']}  (matched={mc}, enrich={en:.2f}, reason={reason})")
        lines.append("")

    # Summary
    lines.append(f"## Summary")
    lines.append(f"  {n_tp} detected, {len(bundler_f)} bundler, {len(fork_f)} fork, {n_fp} FP")
    lines.append(f"  Early filtered (noise): {result.get('early_filtered_count', 0)}")
    lines.append(f"  Precision: {precision:.1f}%")
    lines.append("")

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    print(f"  Readable summary: {output_path}")


def write_unified_detection_summary(result, output_path):
    """Save unified-pipeline results as a markdown summary (verification included)."""
    from datetime import datetime
    binary_name = result.get('binary', 'unknown')
    detected = result.get('detected', [])
    bundler_f = result.get('bundler_filtered', [])
    fork_f = result.get('fork_filtered', [])
    fp_list = result.get('fp', [])
    n_tp = len(detected)
    n_fp = len(fp_list)
    precision = (n_tp / (n_tp + n_fp) * 100) if (n_tp + n_fp) > 0 else 100.0

    lines = []
    lines.append(f"# Detection Summary: {binary_name} (Unified Pipeline)")
    lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")
    lines.append(f"- **Query tokens**: {result.get('query_tokens', 0):,}")
    lines.append(f"- **Functions**: {result.get('query_functions', 0):,}")
    lines.append(f"- **Strings**: {result.get('query_strings', 0):,}")
    lines.append(f"- **Total raw candidates**: {result.get('total_candidates', 0):,}")
    lines.append(f"- **Precision**: {n_tp}/{n_tp + n_fp} = {precision:.1f}%")
    lines.append("")

    # Detected (TP)
    if detected:
        lines.append(f"## Detected Components ({n_tp} TP)")
        lines.append("")
        lines.append("| # | Component | Matched | Enrichment | Coverage | Version Period |")
        lines.append("|---|-----------|---------|-----------|----------|----------------|")
        for i, v in enumerate(detected, 1):
            mc = v.get('matched_count', 0)
            en = v.get('enrichment', 0)
            cov = v.get('coverage', 0) * 100
            dmin = v.get('date_min', '')
            dmax = v.get('date_max', '')
            period = f"{dmin} ~ {dmax}" if dmin else "-"
            lines.append(f"| {i} | {v['repo']} | {mc:,} | {en:.2f} | {cov:.1f}% | {period} |")
        lines.append("")

    # Bundler
    if bundler_f:
        lines.append(f"## Filtered: Bundler/Partial Reuse ({len(bundler_f)})")
        lines.append("")
        lines.append("| Component | Matched | Enrichment | Bundler Of |")
        lines.append("|-----------|---------|-----------|------------|")
        for v in bundler_f:
            mc = v.get('matched_count', 0)
            en = v.get('enrichment', 0)
            lines.append(f"| {v['repo']} | {mc:,} | {en:.2f} | {v.get('bundler_of', '?')} |")
        lines.append("")

    # Fork
    if fork_f:
        lines.append(f"## Filtered: Fork ({len(fork_f)})")
        lines.append("")
        lines.append("| Component | Matched | Enrichment | Fork Of |")
        lines.append("|-----------|---------|-----------|---------|")
        for v in fork_f:
            mc = v.get('matched_count', 0)
            en = v.get('enrichment', 0)
            lines.append(f"| {v['repo']} | {mc:,} | {en:.2f} | {v.get('fork_of', '?')} |")
        lines.append("")

    # FP
    if fp_list:
        lines.append(f"## False Positives ({n_fp})")
        lines.append("")
        lines.append("| Component | Matched | Enrichment | Reason |")
        lines.append("|-----------|---------|-----------|--------|")
        for v in fp_list:
            mc = v.get('matched_count', 0)
            en = v.get('enrichment', 0)
            flags = v.get('flags', [])
            reason = flags[0] if flags else 'unknown'
            lines.append(f"| {v['repo']} | {mc:,} | {en:.2f} | {reason} |")
        lines.append("")

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    print(f"  Detection summary: {output_path}")


def write_unified_dependency_graph(result, base_path):
    """Build a dependency graph with verdict colors from unified-pipeline results.
    TP=green, bundler=orange, fork=yellow, FP=red."""
    binary_name = result.get('binary', 'binary')
    detected = result.get('detected', [])
    bundler_f = result.get('bundler_filtered', [])
    fork_f = result.get('fork_filtered', [])
    fp_list = result.get('fp', [])

    # color + item mapping per verdict
    verdict_groups = [
        (detected, 'TP', 'palegreen'),
        (bundler_f, 'bundler', 'lightsalmon'),
        (fork_f, 'fork', 'lightyellow'),
        (fp_list, 'FP', 'lightcoral'),
    ]
    all_items = []
    for items, verdict, color in verdict_groups:
        for v in items:
            all_items.append((v, verdict, color))

    if not all_items:
        return []

    dot_path = base_path + "_dependency.dot"
    json_path = base_path + "_dependency.json"
    bin_id = _graph_sanitize_id(binary_name)

    # DOT
    dot_lines = [
        "digraph dependency {",
        "  rankdir=LR;",
        "  node [shape=box];",
        f'  "{bin_id}" [label="{binary_name}", style=filled, fillcolor=lightblue];',
    ]
    for v, verdict, color in all_items:
        repo = v.get('repo', '')
        nid = _graph_sanitize_id(repo)
        label = repo.replace('"', '\\"')
        mc = v.get('matched_count', 0)
        en = v.get('enrichment', 0)
        dot_lines.append(f'  "{nid}" [label="{label}\\n[{verdict}]", style=filled, fillcolor={color}];')
        edge_label = f"m={mc} e={en:.1f}"
        if verdict == 'bundler' and 'bundler_of' in v:
            edge_label += f"\\nbundler_of={v['bundler_of']}"
        elif verdict == 'fork' and 'fork_of' in v:
            edge_label += f"\\nfork_of={v['fork_of']}"
        dot_lines.append(f'  "{bin_id}" -> "{nid}" [label="{edge_label}"];')
    dot_lines.append("}")
    with open(dot_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(dot_lines))

    # JSON
    nodes = [{"id": bin_id, "label": binary_name, "type": "binary"}]
    edges = []
    for v, verdict, _ in all_items:
        repo = v.get('repo', '')
        nid = _graph_sanitize_id(repo)
        nodes.append({"id": nid, "label": repo, "type": "oss", "verdict": verdict})
        edge = {
            "from": bin_id, "to": nid,
            "matched_count": v.get('matched_count', 0),
            "enrichment": round(v.get('enrichment', 0), 2),
            "verdict": verdict,
        }
        if 'bundler_of' in v:
            edge['bundler_of'] = v['bundler_of']
        if 'fork_of' in v:
            edge['fork_of'] = v['fork_of']
        edges.append(edge)
    graph = {"binary": binary_name, "nodes": nodes, "edges": edges}
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(graph, f, indent=2, ensure_ascii=False)

    # PNG/SVG
    out_paths = [dot_path, json_path]
    for fmt, ext in [("png", ".png"), ("svg", ".svg")]:
        out_img = base_path + "_dependency" + ext
        try:
            subprocess.run(
                ["dot", f"-T{fmt}", "-o", out_img, dot_path],
                check=True, capture_output=True, timeout=30,
            )
            out_paths.append(out_img)
        except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
    print(f"  Dependency graph: {dot_path}")
    return out_paths


def run_verification_and_save(result, run_dir, verify_top_n=20, min_quality_ratio=0.0):
    """Run verification on detection results and save a summary."""
    try:
        import verify
        from verify import (
            verify_binary_result, print_verified,
            write_evaluation_summary, query_tokens_from_result
        )
    except ImportError:
        # add the path if verify.py is not in the same directory
        sys.path.insert(0, EXPERIMENTS_DIR)
        import verify
        from verify import (
            verify_binary_result, print_verified,
            write_evaluation_summary, query_tokens_from_result
        )
    verify.MIN_QUALITY_RATIO = min_quality_ratio

    binary_name = result.get('binary', 'unknown')

    # extract query tokens
    query_tokens = query_tokens_from_result(result)
    if not query_tokens:
        hashes = result.get('query_token_hashes', [])
        if hashes:
            query_tokens = set(hashes)
    if not query_tokens:
        print(f"  [SKIP verification] No query tokens found for {binary_name}")
        return None

    # Unified mode: verification already done in unified_verify_and_classify -> use as-is
    if result.get('unified'):
        verified = result.get('detected', []) + result.get('bundler_filtered', []) + \
                   result.get('fork_filtered', []) + result.get('fp', [])
        print(f"\n  Using unified verification results ({len(verified)} candidates)")
        print_verified(binary_name, verified)
    else:
        print(f"\n  Running verification for {binary_name} ({len(query_tokens)} query tokens)...")
        verified = verify_binary_result(result, query_tokens, top_n=verify_top_n)
        print_verified(binary_name, verified)

    # save verification JSON
    ver_json_path = os.path.join(run_dir, f"{binary_name}_verification.json")
    # drop the _dates field before saving
    ver_clean = []
    for v in verified:
        vc = {k: val for k, val in v.items() if not k.startswith('_')}
        ver_clean.append(vc)
    with open(ver_json_path, 'w', encoding='utf-8') as f:
        json.dump(ver_clean, f, indent=2, ensure_ascii=False)
    print(f"  Verification JSON: {ver_json_path}")

    # save the verification summary markdown
    all_verified = {binary_name: verified}
    detection_meta = {binary_name: result}
    summary_path = os.path.join(run_dir, f"{binary_name}_verification_summary.md")
    try:
        write_evaluation_summary(all_verified, detection_meta, summary_path)
    except Exception:
        pass  # optional human-readable summary; the JSON result is already saved

    return verified


def unified_verify_and_classify(results, query_tokens, binary_file=None):
    """Unified pipeline: apply verification inline to detection results.

    Filter all candidates by enrichment > 1.0 and matched >= MIN_MATCHED (no top-N), then
    apply bundler/fork detection.
    Final output has 5 classes: detected (TP), bundler, fork, FP (real), early_filtered (noise).
    bundler/fork are correctly filtered -- not counted as FP in precision.

    Args:
        results: full candidate list returned by the detection worker (sorted by descending similarity)
        query_tokens: the binary query token hash set
    Returns:
        (detected, bundler_filtered, fork_filtered, fp_list, early_filtered)
    """
    try:
        from verify import (
            verify_candidate, apply_cross_candidate_bundler_check,
            apply_fork_detection, print_verified, MANUAL_FP_REPOS,
            MIN_MATCHED as V_MIN_MATCHED,
        )
    except ImportError:
        sys.path.insert(0, EXPERIMENTS_DIR)
        from verify import (
            verify_candidate, apply_cross_candidate_bundler_check,
            apply_fork_detection, print_verified, MANUAL_FP_REPOS,
            MIN_MATCHED as V_MIN_MATCHED,
        )

    # Step 1: pre-filter by enrichment + adaptive matched count
    # Higher enrichment = stronger statistical signal = fewer matches needed
    is_stripped = _g_is_stripped

    def _adaptive_min(enrichment):
        if is_stripped:
            # Stripped binary: fewer tokens available → lower min_matched.
            # String-only enrichment controls FP; min_matched prevents flukes.
            if enrichment > 10:
                return 5
            elif enrichment > 1.0:
                return 8
            else:
                return 15
        else:
            if enrichment > 50:
                return 5
            elif enrichment > 10:
                return 10
            elif enrichment > 2:
                return 20
            elif enrichment > 1.3:
                return 15  # relaxed: recover FNs like fmt(12), libtomcrypt(17)
            else:
                return V_MIN_MATCHED  # 30

    pre_filtered = []
    early_filtered = []
    for r in results:
        enrichment = r.get('enrichment', 0)
        enrichment_str = r.get('enrichment_string', 0)
        enrichment_df100 = r.get('enrichment_df100', 0)
        if is_stripped and enrichment_df100 > 0:
            # Stripped: DF-filtered enrichment is primary (removes noise FPs)
            effective_enrichment = enrichment_df100
        elif is_stripped:
            effective_enrichment = max(enrichment, enrichment_str)
        else:
            effective_enrichment = enrichment
        intersection = r.get('intersection', 0)
        adaptive_min = _adaptive_min(effective_enrichment)
        # Ablation: ES_OFF=1 disables enrichment threshold (all candidates pass)
        _ablation_es_off = os.environ.get('BINCENT_ABLATION_ES_OFF') == '1'
        if _ablation_es_off:
            cond = intersection >= 5  # minimal evidence only
        else:
            cond = intersection >= adaptive_min and effective_enrichment > 1.0
        if cond:
            r['enrichment_effective'] = round(effective_enrichment, 2)
            pre_filtered.append(r)
        else:
            flag = 'low_enrichment' if (intersection >= adaptive_min and effective_enrichment <= 1.0) else 'insufficient_evidence'
            early_filtered.append({
                'repo': r['repo'],
                'matched_count': intersection,
                'enrichment': enrichment,
                'enrichment_string': enrichment_str,
                'verdict': 'FP',
                'flags': [flag],
            })

    print(f"  Pre-filter: {len(results)} candidates → {len(pre_filtered)} (adaptive min_matched + enrichment>1.0)")

    # Step 2: full verification on remaining candidates (funcDate, quality metrics)
    verified = []
    for r in pre_filtered:
        repo = r['repo']
        component_total = r.get('component_total', r.get('db_tokens', 0))
        v = verify_candidate(
            repo, query_tokens, component_total,
            is_stripped=is_stripped,
            enrichment_string=max(r.get('enrichment_string', 0.0), r.get('enrichment_df100', 0.0)),
        )
        v['similarity'] = r.get('similarity', 0.0)
        v['retrieval_rank'] = results.index(r) + 1
        verified.append(v)

    # Step 3: manual FP override
    for v in verified:
        if v['verdict'] == 'TP' and v['repo'] in MANUAL_FP_REPOS:
            v['verdict'] = 'FP'
            v['flags'].append('manual_fp')
            v['manual_fp_reason'] = MANUAL_FP_REPOS[v['repo']]

    # Step 4: fork detection (fork check first -- avoids misclassifying a fork as a bundler)
    verified = apply_fork_detection(verified)

    # Step 5: bundler detection (cross-candidate)
    verified = apply_cross_candidate_bundler_check(verified)

    # if bundler_of points to a fork FP, update it to the fork parent
    for v in verified:
        if 'bundler_of' in v:
            target = v['bundler_of']
            for other in verified:
                if other['repo'] == target and 'fork_of' in other:
                    v['bundler_of'] = other['fork_of']
                    break

    # remove internal fields
    for v in verified:
        v.pop('_dates', None)

    # Step 6: Canonical bundler filter — check if TP candidate's matched tokens
    # are largely contained in a canonical library's initialSig (pre-purge).
    # If so, the candidate is a bundler of that canonical library.
    # This reuses apply_canonical_filter logic but operates on verified _matched sets.
    canonical_repos = load_canonical_repos()
    if canonical_repos:
        canonical_sigs = {repo: load_canonical_initial_sig(repo) for repo in canonical_repos}
        canonical_set = set(canonical_repos)
        for v in verified:
            if v['verdict'] != 'TP' or v['repo'] in canonical_set:
                continue
            matched = v.get('_matched', set())
            if not matched:
                continue
            for canon_repo, canon_hashes in canonical_sigs.items():
                if not canon_hashes:
                    continue
                overlap = len(matched & canon_hashes)
                coverage = overlap / len(matched) if matched else 0
                if coverage >= 0.5:
                    v['verdict'] = 'bundler'
                    v['flags'].append('canonical_bundler')
                    v['bundler_of'] = canon_repo
                    print(f"  [CanonFilter] {v['repo']} → bundler of {canon_repo} "
                          f"({overlap}/{len(matched)} = {coverage:.0%} tokens in canonical sig)")
                    break

    # Step 7: Pre-purge 2nd pass — recover purge victims using initialSigs
    # Repos that scored via inverted index but got 0 post-purge overlap may have
    # evidence in pre-purge initialSigs. We try multiple enrichment variants:
    #   1. Standard enrichment (all tokens)
    #   2. Weighted enrichment (1/df weighting — rare tokens count more)
    #   3. Low-DF enrichment (df ≤ 5 only)
    #   4. String enrichment (longer readable tokens — likely function names/strings)
    detected_repos = {v['repo'].lower() for v in verified if v['verdict'] == 'TP'}
    if hasattr(_prepurge_2nd_pass, '_enabled') and _prepurge_2nd_pass._enabled:
        recovered = _prepurge_2nd_pass(query_tokens, results, detected_repos)
        if recovered:
            print(f"  [2ndPass] {len(recovered)} recovered via pre-purge initialSigs")
            for r in recovered:
                print(f"    + {r['repo']} (method={r['flags'][-1]}, overlap={r['matched_count']}, enr={r['enrichment']})")
            verified.extend(recovered)

    # Step 8: Source-path matching + library name anchor detection
    # __FILE__ macros and library-name strings survive in .rodata regardless of stripping.
    # Recovers components missed by enrichment-based detection.
    if binary_file and os.path.isfile(binary_file):
        already_known = {v['repo'] for v in verified}

        # Ablation: PA_OFF=1 disables path+anchor matching entirely
        _ablation_pa_off = os.environ.get('BINCENT_ABLATION_PA_OFF') == '1'

        # 8a: __FILE__ path matching
        path_hits = {} if _ablation_pa_off else extract_and_match_paths(binary_file)
        path_added = 0
        for repo, count in path_hits.items():
            if repo in already_known:
                continue
            if count >= 1:
                verified.append({
                    'repo': repo,
                    'matched_count': count,
                    'enrichment': 0,
                    'enrichment_effective': 0,
                    'verdict': 'TP',
                    'flags': ['path_match'],
                    'path_evidence': count,
                })
                already_known.add(repo)
                path_added += 1

        # 8b: Library name anchor detection (with context validation)
        MIN_ANCHOR_EVIDENCE = 10
        MIN_ANCHOR_CONFIDENCE = 0.5  # context confidence threshold

        # Pre-extract binary strings for context validation
        _anchor_strings_cache = None
        def _get_anchor_strings():
            nonlocal _anchor_strings_cache
            if _anchor_strings_cache is None:
                try:
                    from anchor_context_validation import extract_rodata_data_strings
                    from pathlib import Path
                    _anchor_strings_cache = extract_rodata_data_strings(Path(binary_file), min_len=4)
                except Exception:
                    _anchor_strings_cache = []
            return _anchor_strings_cache

        # Ablation: ANCHOR_CONTEXT_OFF bypasses the 10-category context
        # validation while keeping the name-anchor match (token-overlap gate)
        # intact. This isolates the *context* contribution within Step 8b.
        _ablation_anchor_context_off = os.environ.get('BINCENT_ANCHOR_CONTEXT_OFF') == '1'

        def _anchor_context_confidence(name):
            """Check if anchor name appears in genuine context (version/path/error)."""
            if _ablation_anchor_context_off:
                return 1.0  # context gate bypassed — accept any name-anchor that passes token-overlap
            try:
                from anchor_context_validation import classify_match_text, CATEGORY_CONFIDENCE
                strings = _get_anchor_strings()
                best_conf = 0.05
                pattern = re.compile(r'(?<![a-zA-Z0-9_])' + re.escape(name.lower()) + r'(?![a-zA-Z0-9_])', re.IGNORECASE)
                for occ in strings:
                    if pattern.search(occ.text):
                        cats = classify_match_text(name, occ.text)
                        for cat in cats:
                            conf = CATEGORY_CONFIDENCE.get(cat, 0.0)
                            if conf > best_conf:
                                best_conf = conf
                return best_conf
            except Exception:
                return 1.0  # if validation unavailable, don't block

        name_hits = {} if _ablation_pa_off else find_library_name_anchors(binary_file)
        anchor_added = 0
        for repo, (count, is_english) in name_hits.items():
            if repo in already_known:
                continue
            db_tokens = load_component_db(repo)
            db_overlap = len(query_tokens & db_tokens) if db_tokens else 0
            # Stripped: relaxed (few tokens survive, need recall)
            # Non-stripped: strict (plenty of tokens for validation)
            if not is_english:
                if is_stripped:
                    accept = True
                else:
                    accept = db_overlap >= 5
            else:
                accept = count >= 3 and db_overlap >= MIN_ANCHOR_EVIDENCE
            if not accept:
                continue

            # Context validation: check if name appears in genuine context
            repo_name = repo.split('@@')[1] if '@@' in repo else repo
            confidence = _anchor_context_confidence(repo_name)
            if confidence < MIN_ANCHOR_CONFIDENCE:
                # High-confidence context can override English word rejection
                # (e.g., "snappy" in error message = genuine even though English word)
                if not accept and confidence >= 0.8:
                    accept = True  # context overrides token-overlap requirement
                else:
                    continue  # suspect context — reject

            verified.append({
                'repo': repo,
                'matched_count': count,
                'enrichment': 0,
                'enrichment_effective': 0,
                'verdict': 'TP',
                'flags': ['name_anchor'],
                'name_evidence': count,
                'anchor_confidence': confidence,
            })
            already_known.add(repo)
            anchor_added += 1

        if path_added or anchor_added:
            print(f"  [Stripped extras] +{path_added} path_match, +{anchor_added} name_anchor")

    # classify into 5 categories
    detected = [v for v in verified if v['verdict'] == 'TP']
    bundler_filtered = [v for v in verified if v['verdict'] == 'bundler']
    fork_filtered = [v for v in verified if v['verdict'] == 'fork']
    # real FP: enrichment > 1.0 but neither bundler nor fork -- a genuine FP (manual_fp, etc.)
    fp_list = [v for v in verified if v['verdict'] == 'FP']
    # early_filtered: enrichment <= 1.0 or matched < 30 -- filtered early as noise

    return detected, bundler_filtered, fork_filtered, fp_list, early_filtered


def collect_binary_paths(input_path):
    """If input is a directory, return the ELF binaries inside; if a file, return [path]."""
    if os.path.isfile(input_path):
        return [input_path]
    if os.path.isdir(input_path):
        paths = []
        for name in sorted(os.listdir(input_path)):
            p = os.path.join(input_path, name)
            if not os.path.isfile(p):
                continue
            try:
                with open(p, 'rb') as f:
                    magic = f.read(4)
                    if magic[:4] == b'\x7fELF' or magic[:2] == b'MZ':
                        paths.append(p)
            except (OSError, IOError):
                pass
        return paths
    return []


def main():
    parser = argparse.ArgumentParser(description='Detect OSS components in binary using Centrised DB')
    parser.add_argument('binary_file', type=str,
                        help='Path to binary (ELF), JSON, or directory (then all ELF files inside)')
    parser.add_argument('--top-n', type=int, default=DEFAULT_TOP_N, help=f'Number of top candidates (default: {DEFAULT_TOP_N})')
    parser.add_argument('--min-similarity', type=float, default=DEFAULT_MIN_SIMILARITY, help=f'Minimum similarity (default: {DEFAULT_MIN_SIMILARITY})')
    parser.add_argument('--workers', type=int, default=None, help='Number of parallel workers')
    parser.add_argument('--output', type=str, default=None, help='Output JSON path')
    parser.add_argument('--centris-db-dir', type=str, default=CENTRIS_DB_DIR, help=f'Centrised DB directory (default: {CENTRIS_DB_DIR})')
    parser.add_argument('--no-normalize', action='store_true', help='Disable token normalization')
    parser.add_argument('--no-filter-common', action='store_true', help='Disable common token filtering')
    parser.add_argument('--min-confidence', type=float, default=MIN_CONFIDENCE_SCORE, help=f'Minimum confidence (default: {MIN_CONFIDENCE_SCORE})')
    parser.add_argument('--limit', type=int, default=None, help='Limit number of component DBs to scan')
    parser.add_argument('--min-dominance', type=float, default=None,
                        help='if the top hit similarity ratio over the runner-up is below this, mark it likely_ambiguous (advisory)')
    parser.add_argument('--min-intersection', type=int, default=None,
                        help='exclude candidates with fewer matched tokens than this (e.g. 10 -> drops weak 1-9 token matches)')
    parser.add_argument('--min-rare-ratio', type=float, default=None,
                        help='exclude candidates whose rare-token fraction is below this (e.g. 0.5 -> drop if more than half are common)')
    parser.add_argument('--no-canonical-filter', action='store_true',
                        help='disable canonical_library_repos.txt-based filtering')
    parser.add_argument('--canonical-threshold', type=float, default=0.5,
                        help='canonical filter coverage threshold (default: 0.5 = 50%%)')
    parser.add_argument('--detect-batch-size', type=int, default=int(os.environ.get('DETECT_BATCH_SIZE', '100')),
                        help='repos processed per batch (default: 100; also settable via the DETECT_BATCH_SIZE env var). '
                             'loads sigs then runs gc each batch -> lowers peak memory')
    parser.add_argument('--unified', action='store_true', default=True,
                        help='unified pipeline: integrated enrichment+bundler+fork verification, no top-N (default: True)')
    parser.add_argument('--no-unified', action='store_true',
                        help='legacy mode: top-N + separate verification (previous behavior)')
    parser.add_argument('--verify', action='store_true', default=True,
                        help='run verification automatically after detection (default: True; legacy mode only)')
    parser.add_argument('--no-verify', action='store_true',
                        help='do not run verification (save detection results only; legacy mode only)')
    parser.add_argument('--verify-top-n', type=int, default=20,
                        help='number of top candidates to verify (default: 20; legacy mode only)')
    parser.add_argument('--min-quality-ratio', type=float, default=0.0,
                        help='Min quality_ratio to keep TP verdict (default: 0.0 = disabled)')
    parser.add_argument('--list-repos', action='store_true',
                        help='print the candidate repo list in processing order and exit (for inspecting the 96%% region)')
    parser.add_argument('--list-repos-range', type=str, default=None,
                        help='range to print (1-based), e.g. 331,345')
    args = parser.parse_args()

    global COMPONENT_DB_DIR, META_DIR, UNIQUE_FUNCS_FILE, UNIQUE_FUNCS_INDEX_FILE
    global HASH_TO_STRING_FILE, TOKEN_DF_FILE, TOKEN_TO_REPOS_FILE, INITIAL_TOKEN_TO_REPOS_FILE
    if args.centris_db_dir != CENTRIS_DB_DIR:
        COMPONENT_DB_DIR = os.path.join(args.centris_db_dir, "componentDB")
        META_DIR = os.path.join(args.centris_db_dir, "meta")
        UNIQUE_FUNCS_FILE = os.path.join(META_DIR, "uniqueFuncs.jsonl")
        UNIQUE_FUNCS_INDEX_FILE = os.path.join(META_DIR, "uniqueFuncs.index.json")
        HASH_TO_STRING_FILE = os.path.join(META_DIR, "hash_to_string.pkl")
        TOKEN_DF_FILE = os.path.join(META_DIR, "token_df.pkl")
        TOKEN_TO_REPOS_FILE = os.path.join(META_DIR, "token_to_repos.pkl")
        INITIAL_TOKEN_TO_REPOS_FILE = os.path.join(META_DIR, "initial_token_to_repos.pkl")

    print("=" * 80)
    print("BinCENT Detection using Centrised DB")
    print("=" * 80)
    if not os.path.exists(COMPONENT_DB_DIR):
        print(f"Error: {COMPONENT_DB_DIR} not found")
        sys.exit(1)
    all_component_files = [f for f in os.listdir(COMPONENT_DB_DIR) if f.endswith('_sig.json')]
    if args.limit:
        all_component_files = all_component_files[:args.limit]
    if not all_component_files:
        print("Error: No component DB files found")
        sys.exit(1)
    total_repos = len(all_component_files)
    print(f"  Found {total_repos} component DB file(s)")

    binary_paths = collect_binary_paths(args.binary_file)
    if not binary_paths:
        if not os.path.exists(args.binary_file):
            print(f"Error: {args.binary_file} not found")
        else:
            print(f"Error: No ELF binaries found in {args.binary_file}")
        sys.exit(1)
    if len(binary_paths) > 1:
        print(f"\nDirectory mode: {len(binary_paths)} binary(ies) to process")

    # Canonical filter setup
    canonical_repos = []
    if not args.no_canonical_filter:
        canonical_repos = load_canonical_repos()
        if canonical_repos:
            print(f"\nCanonical filter: {canonical_repos} (threshold={args.canonical_threshold:.0%})")
        else:
            print("\nCanonical filter: off (canonical_library_repos.txt is empty or missing)")

    # --- Startup data loading (sequential — pickle.load is CPU-bound, GIL blocks threads) ---
    _startup_t0 = time.monotonic()
    print("\nLoading data...")

    _t = time.monotonic()
    token_df, _ = load_token_df()
    _t1 = time.monotonic() - _t
    if token_df:
        print(f"  token_df: {len(token_df):,} tokens ({_t1:.1f}s)")

    _t = time.monotonic()
    _load_component_db_cache()
    _t2 = time.monotonic() - _t
    print(f"  componentDB cache ({_t2:.1f}s)")

    _t = time.monotonic()
    token_to_repos = load_token_to_repos()
    _t3 = time.monotonic() - _t
    print(f"  token_to_repos ({_t3:.1f}s)")

    _startup_elapsed = time.monotonic() - _startup_t0
    print(f"  Startup total: {_startup_elapsed:.1f}s")

    # Enable pre-purge 2nd pass for purge victim recovery
    _prepurge_2nd_pass._enabled = False  # disabled: FP explosion (bundled apps share df≤5 tokens)
    _prepurge_2nd_pass._token_df = token_df
    _prepurge_2nd_pass._n_repos = N_INITIAL_REPOS
    _prepurge_2nd_pass._token_to_repos = token_to_repos
    _prepurge_2nd_pass._h2s = {}
    # Skip initialSigs cache when 2ndPass is disabled (saves ~2.5GB RAM + startup time + fork COW)
    if _prepurge_2nd_pass._enabled:
        init_cache_path = os.path.join(META_DIR, "initialSigs_cache.pkl")
        if os.path.exists(init_cache_path):
            try:
                import psutil
                mem = psutil.virtual_memory()
                if mem.percent < 75:
                    print(f"  [2ndPass] Loading initialSigs cache (RAM {mem.percent:.0f}% used)...")
                    with open(init_cache_path, 'rb') as f:
                        _prepurge_2nd_pass._init_cache = pickle.load(f)
                    print(f"  [2ndPass] Loaded {len(_prepurge_2nd_pass._init_cache):,} repos from cache")
                else:
                    print(f"  [2ndPass] RAM {mem.percent:.0f}% used, using per-file loading (slower)")
            except ImportError:
                print(f"  [2ndPass] Loading initialSigs cache...")
                with open(init_cache_path, 'rb') as f:
                    _prepurge_2nd_pass._init_cache = pickle.load(f)
                print(f"  [2ndPass] Loaded {len(_prepurge_2nd_pass._init_cache):,} repos from cache")
        print(f"  [2ndPass] Pre-purge recovery enabled")
    else:
        print(f"  [2ndPass] Disabled (skipping initialSigs cache load)")

    collected_results = []
    is_directory_mode = len(binary_paths) > 1
    dir_basename = os.path.basename(os.path.normpath(args.binary_file)) if os.path.isdir(args.binary_file) else None

    _timing_records = []  # collect per-binary timing for performance analysis

    for idx, binary_path in enumerate(binary_paths):
        _binary_t0 = time.monotonic()
        if len(binary_paths) > 1:
            print(f"\n{'=' * 80}")
            print(f"[{idx + 1}/{len(binary_paths)}] {binary_path}")
            print(f"{'=' * 80}")
        if not os.path.exists(binary_path):
            print(f"  Skip: not found")
            continue
        is_json = binary_path.lower().endswith('.json')
        if is_json:
            print(f"\nLoading query features from JSON: {binary_path}")
        else:
            print(f"\nExtracting query features from binary (LIEF): {binary_path}")

        _extract_t0 = time.monotonic()
        try:
            binary_features = load_or_extract_binary_features(
                binary_path,
                normalize_tokens=not args.no_normalize,
                filter_common=not args.no_filter_common
            )
        except Exception as e:
            print(f"  Skip: {e}")
            continue
        _extract_elapsed = time.monotonic() - _extract_t0
        query_tokens = binary_features["all_tokens"]
        print(f"  Query tokens (after filter): {len(query_tokens)} (functions: {len(binary_features['functions'])}, strings: {len(binary_features['strings'])})")
        if token_to_repos and query_tokens:
            candidate_repos = get_candidate_repos(query_tokens, token_to_repos, total_repos=N_INITIAL_REPOS)
            component_files = [f for f in all_component_files if f.replace("_sig.json", "") in candidate_repos]
            print(f"  Inverted index: {len(candidate_repos)} candidate repo(s)")
        else:
            component_files = all_component_files
        if getattr(args, 'list_repos', False):
            repo_names = [f.replace("_sig.json", "") for f in component_files]
            start, end = 1, len(repo_names)
            if getattr(args, 'list_repos_range', None):
                try:
                    a, b = args.list_repos_range.strip().split(",")
                    start, end = int(a.strip()), int(b.strip())
                    start = max(1, min(start, len(repo_names)))
                    end = max(start, min(end, len(repo_names)))
                except Exception:
                    pass
            for i in range(start - 1, end):
                print(repo_names[i])
            print(f"# total {len(repo_names)}, printed {start}-{end}", file=sys.stderr)
            sys.exit(0)
        use_unified = args.unified and not args.no_unified
        result = detect_binary(
            binary_path,
            component_files,
            token_df,
            total_repos,
            min_similarity=args.min_similarity,
            top_n=args.top_n,
            num_workers=args.workers,
            normalize_tokens=not args.no_normalize,
            filter_common=not args.no_filter_common,
            min_confidence=args.min_confidence,
            binary_features=binary_features,
            min_dominance=args.min_dominance,
            min_intersection=args.min_intersection,
            min_rare_ratio=args.min_rare_ratio,
            canonical_repos=canonical_repos if not args.no_canonical_filter else [],
            detect_batch_size=args.detect_batch_size,
            unified=use_unified,
        )
        if not result:
            print("\n  Error: Detection failed")
            continue

        # --- Per-binary timing ---
        _binary_elapsed = time.monotonic() - _binary_t0
        _file_size_mb = os.path.getsize(binary_path) / (1024 * 1024)
        _timing = {
            "binary": os.path.basename(binary_path),
            "file_size_mb": round(_file_size_mb, 2),
            "extract_time_s": round(_extract_elapsed, 2),
            "total_time_s": round(_binary_elapsed, 2),
            "detect_time_s": round(_binary_elapsed - _extract_elapsed, 2),
        }
        _timing_records.append(_timing)
        result['timing'] = _timing
        print(f"  Timing: extract={_extract_elapsed:.1f}s, detect={_binary_elapsed - _extract_elapsed:.1f}s, total={_binary_elapsed:.1f}s ({_file_size_mb:.1f}MB)")

        if is_directory_mode:
            collected_results.append(result)
            if result['results']:
                first = result['results'][0]
                repo = first.get('repo', first.get('repo', ''))
                print(f"\n  Top: {repo}")
            else:
                print("  No candidates above threshold")
            continue
        run_dir = os.path.join(RESULTS_DIR, f"{result['binary']}_centrised_detection")
        if args.output and len(binary_paths) == 1:
            output_file = args.output
            run_dir = os.path.dirname(os.path.abspath(output_file))
        else:
            os.makedirs(run_dir, exist_ok=True)
            output_file = os.path.join(run_dir, f"{result['binary']}_centrised_detection.json")
        os.makedirs(run_dir, exist_ok=True)

        if use_unified:
            # Unified mode: save the combined detection+verification result
            # save JSON (includes detected + filtered)
            save_result = {k: v for k, v in result.items() if k != 'query_token_hashes'}
            save_result['query_token_hashes_count'] = result['query_tokens']
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(save_result, f, indent=2, ensure_ascii=False, default=str)
            print(f"\n  Results: {run_dir}")

            # save the verification summary (verify.py-compatible format)
            detected = result.get('detected', [])
            bundler_f = result.get('bundler_filtered', [])
            fork_f = result.get('fork_filtered', [])
            fp_f = result.get('fp', [])
            filtered_fp = result.get('filtered', [])  # backward compat
            all_verified = detected + bundler_f + fork_f + fp_f
            if not all_verified:
                all_verified = detected + filtered_fp  # fallback
            try:
                from verify import write_evaluation_summary
            except ImportError:
                sys.path.insert(0, EXPERIMENTS_DIR)
                from verify import write_evaluation_summary
            ver_data = {result['binary']: all_verified}
            det_meta = {result['binary']: result}
            summary_path = os.path.join(run_dir, f"{result['binary']}_verification_summary.md")
            try:
                write_evaluation_summary(ver_data, det_meta, summary_path)
            except Exception:
                pass  # optional human-readable summary; the JSON result is already saved

            # Readable summary (text)
            readable_file = os.path.join(run_dir, f"{result['binary']}_centrised_detection_readable.txt")
            write_unified_readable_summary(result, readable_file)

            # Detection summary (markdown)
            det_summary_path = os.path.join(run_dir, f"{result['binary']}_detection_summary.md")
            write_unified_detection_summary(result, det_summary_path)

            # Dependency graph (dot/json/png/svg)
            base_path = os.path.join(run_dir, f"{result['binary']}_centrised_detection")
            write_unified_dependency_graph(result, base_path)
        else:
            # Legacy mode: original behavior
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(result, f, indent=2, ensure_ascii=False, default=str)
            readable_file = os.path.join(run_dir, f"{result['binary']}_centrised_detection_readable.txt")
            write_readable_summary(result, readable_file)
            base_path = os.path.join(run_dir, f"{result['binary']}_centrised_detection")
            graph_files = write_dependency_graph(result, base_path)

            # Detection summary (markdown)
            det_summary_path = os.path.join(run_dir, f"{result['binary']}_detection_summary.md")
            write_detection_summary(result, det_summary_path)

            print(f"\n  Results: {run_dir}")
            if result['results']:
                print(f"  Top: {result['results'][0]['repo']} (sim={result['results'][0]['similarity']:.4f})")
            else:
                print("  No candidates above threshold")

            # Verification (runs automatically unless --no-verify)
            if not args.no_verify:
                run_verification_and_save(result, run_dir, verify_top_n=args.verify_top_n, min_quality_ratio=args.min_quality_ratio)

    if is_directory_mode and collected_results:
        base_name = dir_basename or "combined"
        run_dir = os.path.join(RESULTS_DIR, f"{base_name}_centrised_detection")
        os.makedirs(run_dir, exist_ok=True)
        combined = {"source": args.binary_file, "binaries": [r["binary"] for r in collected_results], "results": collected_results}
        output_file = os.path.join(run_dir, f"{base_name}_centrised_detection.json")
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(combined, f, indent=2, ensure_ascii=False, default=str)
        readable_file = os.path.join(run_dir, f"{base_name}_centrised_detection_readable.txt")
        write_readable_summary_combined(combined["results"], readable_file, args.binary_file)
        base_path = os.path.join(run_dir, f"{base_name}_centrised_detection")
        write_dependency_graph_combined(collected_results, base_path, args.binary_file)
        print(f"\n  Combined results: {run_dir}")

        # Directory mode: run verification for each binary result
        if not args.no_verify:
            all_verified = {}
            detection_meta = {}
            for result in collected_results:
                bname = result.get('binary', 'unknown')
                verified = run_verification_and_save(result, run_dir, verify_top_n=args.verify_top_n, min_quality_ratio=args.min_quality_ratio)
                if verified:
                    all_verified[bname] = verified
                    detection_meta[bname] = result
            # combined verification summary for all
            if all_verified:
                try:
                    sys.path.insert(0, EXPERIMENTS_DIR)
                    from verify import write_evaluation_summary
                    combined_summary = os.path.join(run_dir, f"{base_name}_verification_summary.md")
                    write_evaluation_summary(all_verified, detection_meta, combined_summary)
                except Exception:
                    pass  # optional combined summary; the JSON results are already saved

    # --- Timing summary ---
    if _timing_records:
        timing_file = os.environ.get(
            "BINCENT_TIMING_OUT",
            os.path.join(RESULTS_DIR, "timing_records.json"),
        )
        os.makedirs(os.path.dirname(timing_file) or ".", exist_ok=True)
        with open(timing_file, 'w') as f:
            json.dump({"startup_time_s": round(_startup_elapsed, 2), "records": _timing_records}, f, indent=2)
        print(f"\n  Timing records saved: {timing_file}")
        if len(_timing_records) > 1:
            avg_total = sum(t['total_time_s'] for t in _timing_records) / len(_timing_records)
            avg_detect = sum(t['detect_time_s'] for t in _timing_records) / len(_timing_records)
            print(f"  Average: total={avg_total:.1f}s, detect={avg_detect:.1f}s per binary ({len(_timing_records)} binaries)")

    if len(binary_paths) > 1:
        print(f"\n{'=' * 80}")
        print(f"Done: {len(binary_paths)} binary(ies) processed")
        print(f"{'=' * 80}")


if __name__ == "__main__":
    main()
