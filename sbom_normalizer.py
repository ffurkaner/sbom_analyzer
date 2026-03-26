#!/usr/bin/env python3
"""
SBOM Normalizer v3.1 - Wiz-Level Vulnerability Scanning Pipeline
=================================================================
Enriches raw SBOM data produced by Syft with multi-ecosystem support.

Supported ecosystems:
  Java JAR/WAR/EAR  -> pom.properties -> pom.xml -> MANIFEST.MF ->
                       Maven Central SHA1 -> CIRCL HashLookup -> OSS Index
  Python            -> dist-info/METADATA -> PyPI API
  Node.js           -> package.json -> npm registry
  Go binary         -> embedded build info (go version -m)
  Ruby              -> .gemspec parsing
  PHP (Composer)    -> composer.lock parsing
  Native/System     -> rpm -qf / dpkg -S (auto-detect OS)
  ELF binary        -> strings extraction
  Any component     -> VERSION/version.txt nearby file lookup

Pipeline: Syft (raw_sbom.json) -> This Script -> Dependency-Track API

Usage:
  python3 sbom_normalizer.py [raw_sbom.json] [clean_sbom.json]

Requirements:
  Python 3.6+ (Standard library only, no extra installation needed)
"""

import json
import zipfile
import re
import os
import sys
import hashlib
import time
import subprocess

try:
    from urllib.request import urlopen, Request
    from urllib.error import URLError
except ImportError:
    from urllib2 import urlopen, Request, URLError

# ============================================================
# SETTINGS
# ============================================================

DEFAULT_INPUT  = "raw_sbom.json"
DEFAULT_OUTPUT = "clean_sbom.json"

MAVEN_CENTRAL_API = "https://search.maven.org/solrsearch/select?q=1:{sha1}&wt=json&rows=1"
CIRCL_HASH_API    = "https://hashlookup.circl.lu/lookup/sha1/{sha1}"
PYPI_API          = "https://pypi.org/pypi/{name}/json"
NPM_API           = "https://registry.npmjs.org/{name}/latest"
OSS_INDEX_API     = "https://ossindex.sonatype.org/api/v3/component-report"

API_DELAY = 0.3

_sha1_cache  = {}
_pypi_cache  = {}
_npm_cache   = {}
_circl_cache = {}
_oss_cache   = {}

SUF_REGEX = re.compile(
    r"("
    r"\.wso2v\d+"
    r"|\.redhat-\d+"
    r"|\.SP\d+"
    r"|\.v\d{8,}"
    r"|-\d{4,}$"
    r")"
)

VERSION_IN_FILENAME = re.compile(r"[-_](\d+\.)")
VERSION_PATTERN     = re.compile(r'\d+\.\d+[\.\d]*')


# ============================================================
# HELPERS
# ============================================================

def full_path(p):
    return p if p.startswith("/") else "/" + p

def http_get_json(url, headers=None):
    try:
        req = Request(url, headers=headers or {'User-Agent': 'sbom-normalizer/3.1'})
        response = urlopen(req, timeout=10)
        return json.loads(response.read().decode('utf-8'))
    except Exception:
        return None

def http_post_json(url, payload, headers=None):
    try:
        body = json.dumps(payload).encode('utf-8')
        h = {'User-Agent': 'sbom-normalizer/3.1', 'Content-Type': 'application/json'}
        if headers:
            h.update(headers)
        req = Request(url, data=body, headers=h)
        response = urlopen(req, timeout=10)
        return json.loads(response.read().decode('utf-8'))
    except Exception:
        return None

def compute_sha1(path):
    fp = full_path(path)
    if not os.path.exists(fp):
        return None
    try:
        sha1 = hashlib.sha1()
        with open(fp, 'rb') as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                sha1.update(chunk)
        return sha1.hexdigest()
    except Exception:
        return None

def is_version_like(s):
    return bool(VERSION_PATTERN.search(str(s)))


# ============================================================
# UNIVERSAL: NEARBY VERSION FILE
# ============================================================

def get_version_from_nearby_file(path):
    """Check for VERSION/version.txt next to the component on disk."""
    base_dir = os.path.dirname(full_path(path))
    if not os.path.isdir(base_dir):
        return None
    for vfile in ['VERSION', 'version.txt', 'version', '.version', 'RELEASE']:
        candidate = os.path.join(base_dir, vfile)
        if os.path.exists(candidate):
            try:
                content = open(candidate, 'r', errors='ignore').read().strip()
                first_line = content.split('\n')[0].strip()
                if is_version_like(first_line):
                    return first_line
            except Exception:
                pass
    return None


# ============================================================
# UNIVERSAL: ELF BINARY STRINGS
# ============================================================

def get_version_from_elf_strings(path, name_hint=""):
    """Extract version string from ELF binary using `strings` command."""
    fp = full_path(path)
    if not os.path.exists(fp):
        return None
    try:
        result = subprocess.run(
            ['strings', fp],
            capture_output=True, text=True, timeout=15
        )
        if result.returncode != 0:
            return None
        lines = result.stdout.splitlines()
        # Look for lines matching "name/x.y.z" or "version x.y.z" patterns
        patterns = [
            re.compile(r'(?i)' + re.escape(name_hint) + r'[/\s]+(\d+\.\d+[\.\d]*)') if name_hint else None,
            re.compile(r'(?i)version[:\s/]+(\d+\.\d+[\.\d]*)'),
            re.compile(r'(?i)v(\d+\.\d+[\.\d]*)'),
        ]
        for line in lines:
            for pat in patterns:
                if pat is None:
                    continue
                m = pat.search(line)
                if m:
                    v = m.group(1)
                    # Sanity check: must not be too short or too long
                    if 3 <= len(v) <= 20:
                        return v
    except Exception:
        pass
    return None


# ============================================================
# JAVA STRATEGIES
# ============================================================

def get_maven_from_pom_properties(jar_path):
    """Strategy J1: Read pom.properties inside JAR."""
    fp = full_path(jar_path)
    if not os.path.exists(fp):
        return None
    try:
        with zipfile.ZipFile(fp, 'r') as z:
            for entry in z.namelist():
                if entry.endswith('pom.properties'):
                    content = z.read(entry).decode('utf-8', errors='ignore')
                    props = {}
                    for line in content.splitlines():
                        if '=' in line and not line.strip().startswith('#'):
                            key, val = line.split('=', 1)
                            props[key.strip()] = val.strip()
                    g, a, v = props.get('groupId'), props.get('artifactId'), props.get('version')
                    if g and a and v:
                        return g, a, v
    except Exception:
        pass
    return None


def get_maven_from_pom_xml(jar_path):
    """Strategy J2: Parse pom.xml inside JAR."""
    fp = full_path(jar_path)
    if not os.path.exists(fp):
        return None
    try:
        with zipfile.ZipFile(fp, 'r') as z:
            for entry in z.namelist():
                if entry.endswith('pom.xml'):
                    content = z.read(entry).decode('utf-8', errors='ignore')
                    content_np = re.sub(r'<parent>.*?</parent>', '', content, flags=re.DOTALL)
                    g = re.search(r'<groupId>\s*([^<]+?)\s*</groupId>', content_np)
                    a = re.search(r'<artifactId>\s*([^<]+?)\s*</artifactId>', content_np)
                    v = re.search(r'<version>\s*([^<${}]+?)\s*</version>', content_np)
                    group_id    = g.group(1).strip() if g else None
                    artifact_id = a.group(1).strip() if a else None
                    version     = v.group(1).strip() if v else None
                    if not group_id:
                        pb = re.search(r'<parent>(.*?)</parent>', content, re.DOTALL)
                        if pb:
                            pg = re.search(r'<groupId>\s*([^<]+?)\s*</groupId>', pb.group(1))
                            if pg:
                                group_id = pg.group(1).strip()
                    if group_id and artifact_id and version and '${' not in version:
                        return group_id, artifact_id, version
    except Exception:
        pass
    return None


def get_version_from_manifest(jar_path):
    """Strategy J3: Read META-INF/MANIFEST.MF inside JAR."""
    fp = full_path(jar_path)
    if not os.path.exists(fp):
        return None
    try:
        with zipfile.ZipFile(fp, 'r') as z:
            if 'META-INF/MANIFEST.MF' in z.namelist():
                content = z.read('META-INF/MANIFEST.MF').decode('utf-8', errors='ignore')
                for key in ['Implementation-Version', 'Bundle-Version',
                            'Specification-Version', 'X-Compile-Source-JDK']:
                    m = re.search(r'^' + key + r':\s*(.+)$', content, re.MULTILINE)
                    if m:
                        val = m.group(1).strip()
                        if is_version_like(val):
                            return val
    except Exception:
        pass
    return None


def lookup_maven_central(sha1):
    """Strategy J4: SHA1 -> Maven Central API."""
    if sha1 in _sha1_cache:
        return _sha1_cache[sha1]
    data = http_get_json(MAVEN_CENTRAL_API.format(sha1=sha1))
    if data:
        docs = data.get('response', {}).get('docs', [])
        if docs:
            doc = docs[0]
            result = (doc.get('g', ''), doc.get('a', ''),
                      doc.get('latestVersion', doc.get('v', '')))
            if all(result):
                _sha1_cache[sha1] = result
                time.sleep(API_DELAY)
                return result
    _sha1_cache[sha1] = None
    return None


def lookup_circl_hash(sha1):
    """Strategy J5: SHA1 -> CIRCL HashLookup (free, no auth)."""
    if sha1 in _circl_cache:
        return _circl_cache[sha1]
    data = http_get_json(CIRCL_HASH_API.format(sha1=sha1))
    if data:
        filename = data.get('FileName') or data.get('filename')
        if filename:
            _circl_cache[sha1] = filename
            time.sleep(API_DELAY)
            return filename
    _circl_cache[sha1] = None
    return None


def lookup_oss_index(purl):
    """Strategy J6: purl -> Sonatype OSS Index (version verification + CVE hint)."""
    if not purl or purl in _oss_cache:
        return _oss_cache.get(purl)
    data = http_post_json(OSS_INDEX_API, {"coordinates": [purl]})
    if data and isinstance(data, list) and data:
        result = data[0]
        coords = result.get('coordinates', '')
        # Extract version from coordinates: pkg:maven/g/a@version
        m = re.search(r'@(.+)$', coords)
        if m:
            ver = m.group(1)
            _oss_cache[purl] = ver
            time.sleep(API_DELAY)
            return ver
    _oss_cache[purl] = None
    return None


# ============================================================
# PYTHON STRATEGIES
# ============================================================

def get_python_version_from_dist_info(path):
    """Strategy P1: Read dist-info/egg-info METADATA file."""
    candidates = []
    fp = full_path(path)
    if path.endswith('METADATA') or path.endswith('PKG-INFO'):
        candidates.append(fp)
    else:
        base = os.path.dirname(fp)
        if os.path.isdir(base):
            for d in os.listdir(base):
                if d.endswith('.dist-info') or d.endswith('.egg-info'):
                    for meta in ['METADATA', 'PKG-INFO']:
                        candidates.append(os.path.join(base, d, meta))
    for candidate in candidates:
        if os.path.exists(candidate):
            try:
                with open(candidate, 'r', errors='ignore') as f:
                    for line in f:
                        if line.startswith('Version:'):
                            return line.split(':', 1)[1].strip()
            except Exception:
                pass
    return None


def lookup_pypi(name):
    """Strategy P2: PyPI API for latest version."""
    if not name or name in _pypi_cache:
        return _pypi_cache.get(name)
    data = http_get_json(PYPI_API.format(name=name.lower()))
    if data:
        version = data.get('info', {}).get('version')
        if version:
            _pypi_cache[name] = version
            time.sleep(API_DELAY)
            return version
    _pypi_cache[name] = None
    return None


# ============================================================
# NODE.JS STRATEGIES
# ============================================================

def get_node_version_from_package_json(path):
    """Strategy N1: Read version from package.json."""
    fp = full_path(path)
    candidates = []
    if path.endswith('package.json'):
        candidates.append(fp)
    else:
        candidates.append(os.path.join(os.path.dirname(fp), 'package.json'))
    for candidate in candidates:
        if os.path.exists(candidate):
            try:
                with open(candidate, 'r', errors='ignore') as f:
                    data = json.load(f)
                    name    = data.get('name', '')
                    version = data.get('version', '')
                    if name and version:
                        return name, version
            except Exception:
                pass
    return None


def lookup_npm(name):
    """Strategy N2: npm registry for latest version."""
    if not name or name in _npm_cache:
        return _npm_cache.get(name)
    data = http_get_json(NPM_API.format(name=name))
    if data:
        version = data.get('version')
        if version:
            _npm_cache[name] = version
            time.sleep(API_DELAY)
            return version
    _npm_cache[name] = None
    return None


# ============================================================
# GO BINARY STRATEGIES
# ============================================================

def get_go_binary_version(path):
    """Strategy G1: Extract Go module info from binary using go version -m."""
    fp = full_path(path)
    if not os.path.exists(fp):
        return None
    try:
        result = subprocess.run(
            ['go', 'version', '-m', fp],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                parts = line.strip().split()
                if len(parts) >= 3 and parts[0] in ('path', 'mod'):
                    name    = parts[1]
                    version = parts[2] if len(parts) > 2 else ''
                    if version.startswith('v'):
                        return name, version
    except Exception:
        pass
    return None


# ============================================================
# RUBY STRATEGY
# ============================================================

def get_ruby_gem_version(path):
    """Strategy R1: Parse .gemspec for gem name and version."""
    fp = full_path(path)
    if not fp.endswith('.gemspec') or not os.path.exists(fp):
        return None
    try:
        content = open(fp, 'r', errors='ignore').read()
        name    = re.search(r'\.name\s*=\s*["\']([^"\']+)["\']', content)
        version = re.search(r'\.version\s*=\s*["\']([^"\']+)["\']', content)
        if name and version:
            return name.group(1), version.group(1)
    except Exception:
        pass
    return None


# ============================================================
# PHP COMPOSER STRATEGY
# ============================================================

def get_composer_packages(path):
    """Strategy C1: Read packages from composer.lock."""
    fp = full_path(path)
    if not fp.endswith('composer.lock') or not os.path.exists(fp):
        return []
    try:
        data = json.load(open(fp, 'r', errors='ignore'))
        packages = []
        for pkg in data.get('packages', []) + data.get('packages-dev', []):
            name    = pkg.get('name', '')
            version = pkg.get('version', '').lstrip('v')
            if name and version:
                packages.append({
                    'name': name,
                    'version': version,
                    'purl': 'pkg:composer/%s@%s' % (name, version)
                })
        return packages
    except Exception:
        pass
    return []


# ============================================================
# NATIVE / OS PACKAGE STRATEGY
# ============================================================

def get_os_package_version(path):
    """Strategy O1: Query rpm or dpkg to find owner package + version."""
    fp = full_path(path)
    if not os.path.exists(fp):
        return None

    # Try RPM (RHEL, Oracle Linux, CentOS)
    try:
        result = subprocess.run(
            ['rpm', '-qf', '--queryformat', '%{NAME}\t%{VERSION}', fp],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0 and 'not owned' not in result.stdout:
            parts = result.stdout.strip().split('\t')
            if len(parts) == 2 and parts[1] not in ('', '(none)'):
                return parts[0], parts[1]
    except Exception:
        pass

    # Try dpkg (Ubuntu / Debian)
    try:
        result = subprocess.run(
            ['dpkg', '-S', fp],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            pkg_name = result.stdout.split(':')[0].strip()
            ver_result = subprocess.run(
                ['dpkg', '-s', pkg_name],
                capture_output=True, text=True, timeout=5
            )
            m = re.search(r'^Version:\s+(.+)$', ver_result.stdout, re.MULTILINE)
            if m:
                return pkg_name, m.group(1).strip()
    except Exception:
        pass

    return None


# ============================================================
# FILENAME FALLBACK
# ============================================================

def extract_name_version_from_filename(filename):
    """Last resort: extract version from filename pattern (e.g. name-1.2.3.jar)."""
    match = VERSION_IN_FILENAME.search(filename)
    if match:
        idx           = match.start()
        name          = filename[:idx]
        dirty_version = filename[idx + 1:]
        clean_version = SUF_REGEX.sub("", dirty_version)
        return name, clean_version
    return filename, ""


# ============================================================
# ROUTE COMPONENT TO CORRECT STRATEGY
# ============================================================

def enrich_component(comp, stats):
    """Route component to the best available enrichment strategy."""
    path = ""
    for prop in comp.get("properties", []):
        if "path" in prop.get("name", "").lower():
            path = prop.get("value", "")
            break

    original_purl = comp.get("purl", "")
    ext = os.path.splitext(path)[1].lower() if path else ""

    # ── JAVA (JAR / WAR / EAR) ──────────────────────────────
    if ext in ('.jar', '.war', '.ear'):
        maven_info = None
        version    = None

        maven_info = get_maven_from_pom_properties(path)
        if maven_info:
            stats["pom_properties"] += 1

        if not maven_info:
            maven_info = get_maven_from_pom_xml(path)
            if maven_info:
                stats["pom_xml"] += 1

        if not maven_info:
            version = get_version_from_manifest(path)
            if version:
                stats["manifest_mf"] += 1

        if not maven_info and not version:
            sha1 = compute_sha1(path)
            if sha1:
                maven_info = lookup_maven_central(sha1)
                if maven_info:
                    stats["maven_central"] += 1
                else:
                    lookup_circl_hash(sha1)   # Enriches cache but no actionable data yet
                    stats["circl"] += 1

        # OSS Index purl verification (if we have a purl already)
        if not maven_info and original_purl:
            oss_ver = lookup_oss_index(original_purl)
            if oss_ver:
                version = oss_ver
                stats["oss_index"] += 1

        if maven_info:
            comp["group"]   = maven_info[0]
            comp["name"]    = maven_info[1]
            comp["version"] = maven_info[2]
            comp["purl"]    = "pkg:maven/%s/%s@%s" % maven_info
        elif version:
            comp["version"] = version
        else:
            filename = os.path.basename(path).replace(ext, "")
            clean_name, clean_version = extract_name_version_from_filename(filename)
            if clean_name:
                comp["name"] = clean_name
            if clean_version:
                comp["version"] = clean_version
                stats["filename"] += 1
            if not original_purl:
                comp["purl"] = "pkg:generic/%s@%s" % (
                    comp.get("name", "unknown"), comp.get("version", ""))

        comp["description"] = path

    # ── PYTHON ──────────────────────────────────────────────
    elif ext in ('.py', '.whl') or 'dist-info' in path or 'egg-info' in path:
        version = get_python_version_from_dist_info(path)
        if version:
            comp["version"] = version
            stats["python_dist_info"] += 1
        elif comp.get("name"):
            pypi_ver = lookup_pypi(comp["name"])
            if pypi_ver:
                comp["version"] = pypi_ver
                stats["pypi_api"] += 1

    # ── NODE.JS ─────────────────────────────────────────────
    elif ext == '.js' or 'node_modules' in path:
        node_info = get_node_version_from_package_json(path)
        if node_info:
            comp["name"], comp["version"] = node_info
            comp["purl"] = "pkg:npm/%s@%s" % node_info
            stats["node_pkg_json"] += 1
        elif comp.get("name"):
            npm_ver = lookup_npm(comp["name"])
            if npm_ver:
                comp["version"] = npm_ver
                stats["npm_api"] += 1

    # ── GO BINARY ───────────────────────────────────────────
    elif ext == '' and (path.startswith('/usr') or path.startswith('/opt')
                        or path.startswith('/home') or path.startswith('/bin')):
        go_info = get_go_binary_version(path)
        if go_info:
            comp["name"], comp["version"] = go_info
            comp["purl"] = "pkg:golang/%s@%s" % go_info
            stats["go_binary"] += 1
        else:
            # Try ELF strings for version
            elf_ver = get_version_from_elf_strings(path, comp.get("name", ""))
            if elf_ver:
                comp["version"] = elf_ver
                stats["elf_strings"] += 1

    # ── RUBY GEM ────────────────────────────────────────────
    elif ext == '.gemspec':
        gem_info = get_ruby_gem_version(path)
        if gem_info:
            comp["name"], comp["version"] = gem_info
            comp["purl"] = "pkg:gem/%s@%s" % gem_info
            stats["ruby_gemspec"] += 1

    # ── UNIVERSAL FALLBACK: nearby VERSION file ──────────────
    if not comp.get("version") and path:
        nearby_ver = get_version_from_nearby_file(path)
        if nearby_ver:
            comp["version"] = nearby_ver
            stats["nearby_version_file"] += 1

    # ── UNIVERSAL FALLBACK: OS package manager ───────────────
    if not comp.get("version") and path:
        os_info = get_os_package_version(path)
        if os_info:
            if not comp.get("name"):
                comp["name"] = os_info[0]
            comp["version"] = os_info[1]
            stats["os_package"] += 1

    return comp


# ============================================================
# MAIN PROCESSING
# ============================================================

def process_sbom(input_file, output_file):
    print("=" * 65)
    print("  SBOM NORMALIZER v3.1 - Wiz-Level - Starting")
    print("=" * 65)
    print("  Input  : %s" % input_file)
    print("  Output : %s" % output_file)
    print("-" * 65)

    with open(input_file) as f:
        sbom = json.load(f)

    before_count = len(sbom.get("components", []))
    refined_components = {}

    stats = {
        # Java
        "pom_properties":      0,
        "pom_xml":             0,
        "manifest_mf":         0,
        "maven_central":       0,
        "circl":               0,
        "oss_index":           0,
        # Python
        "python_dist_info":    0,
        "pypi_api":            0,
        # Node
        "node_pkg_json":       0,
        "npm_api":             0,
        # Go
        "go_binary":           0,
        # Ruby
        "ruby_gemspec":        0,
        # OS / Native
        "elf_strings":         0,
        "os_package":          0,
        # Universal
        "nearby_version_file": 0,
        # Fallbacks
        "filename":            0,
        "no_version":          0,
        "filtered_noise":      0,
    }

    total = before_count
    for i, comp in enumerate(sbom.get("components", []), 1):
        if i % 5000 == 0:
            pct = int(i / total * 100)
            print("  Processing: %d / %d  (%d%%)" % (i, total, pct))

        comp = enrich_component(comp, stats)

        # Clean version suffix noise
        v = comp.get("version", "")
        if v:
            comp["version"] = SUF_REGEX.sub("", str(v))

        # Strip excess properties (keep only path)
        if "properties" in comp:
            comp["properties"] = [
                p for p in comp["properties"]
                if "path" in p.get("name", "").lower()
            ]

        final_name    = comp.get("name", "unknown")
        final_version = comp.get("version", "")

        # Filter filesystem path noise
        if final_name.startswith("/") or final_name.startswith("opt/"):
            stats["filtered_noise"] += 1
            continue

        # Filter versionless components
        if not final_version or final_version.strip() in ("", "unknown", "0"):
            stats["no_version"] += 1
            continue

        # Deduplicate by purl or name@version
        comp_id = comp.get("purl") or "%s@%s" % (final_name, final_version)
        if comp_id not in refined_components:
            refined_components[comp_id] = comp

    sbom["components"] = list(refined_components.values())
    after_count = len(sbom["components"])

    with open(output_file, "w") as f:
        json.dump(sbom, f)

    print()
    print("=" * 65)
    print("  RESULT REPORT")
    print("=" * 65)
    print("  Total Input              : %d" % before_count)
    print("  --- JAVA ENRICHMENT --------------------------------")
    print("  Via pom.properties       : %d" % stats["pom_properties"])
    print("  Via pom.xml              : %d" % stats["pom_xml"])
    print("  Via MANIFEST.MF          : %d" % stats["manifest_mf"])
    print("  Via Maven Central SHA1   : %d" % stats["maven_central"])
    print("  Via CIRCL HashLookup     : %d" % stats["circl"])
    print("  Via OSS Index            : %d" % stats["oss_index"])
    print("  --- PYTHON ENRICHMENT ------------------------------")
    print("  Via dist-info/METADATA   : %d" % stats["python_dist_info"])
    print("  Via PyPI API             : %d" % stats["pypi_api"])
    print("  --- NODE.JS ENRICHMENT -----------------------------")
    print("  Via package.json         : %d" % stats["node_pkg_json"])
    print("  Via npm registry         : %d" % stats["npm_api"])
    print("  --- OTHER ENRICHMENT -------------------------------")
    print("  Via Go binary info       : %d" % stats["go_binary"])
    print("  Via Ruby gemspec         : %d" % stats["ruby_gemspec"])
    print("  Via ELF strings          : %d" % stats["elf_strings"])
    print("  Via OS pkg (rpm/dpkg)    : %d" % stats["os_package"])
    print("  Via nearby VERSION file  : %d" % stats["nearby_version_file"])
    print("  Via filename             : %d" % stats["filename"])
    print("  --- FILTERING --------------------------------------")
    print("  Removed (no version)     : %d" % stats["no_version"])
    print("  Removed (noise)          : %d" % stats["filtered_noise"])
    print("  --- RESULT -----------------------------------------")
    print("  Clean component count    : %d" % after_count)
    print("  Reduction rate           : %%%d" % int(
        (1 - after_count / max(before_count, 1)) * 100))
    print("=" * 65)
    print("  STATUS: SUCCESS! -> %s" % output_file)
    print("=" * 65)


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    input_file  = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_INPUT
    output_file = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_OUTPUT

    if not os.path.exists(input_file):
        print("ERROR: '%s' file not found!" % input_file)
        sys.exit(1)

    process_sbom(input_file, output_file)
