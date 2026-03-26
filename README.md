# SBOM Normalizer (Wiz-Level Vulnerability Pipeline)

A highly advanced, multi-ecosystem Software Bill of Materials (SBOM) normalizer and enricher. This tool takes raw CycloneDX JSON output from Syft and significantly enhances its fidelity. It acts as the critical middle tier in an agentless, Wiz-style vulnerability scanning pipeline.

By combining deep local file introspection with external API validations, it identifies "hidden" components (e.g., repackaged JARs, embedded Go modules, native OS packages) that standard scanners often miss or classify incorrectly.

## Why This Exists?

Standard container/filesystem scanners often suffer from:
1. False Positives: Generating generic "pkg:generic" components without proper versions.
2. Repackaged Archives: Failing to identify embedded or repackaged .jar files lacking standard metadata.
3. Ecosystem Blindspots: Missing custom VERSION files or embedded ELF strings.

This script solves these issues by routing every single component through an aggressive, multi-layered enrichment strategy.

## Supported Ecosystems & Strategies

### Java (JAR / WAR / EAR)
Java components are processed through a cascading pipeline until a match is found:
1. pom.properties - Direct extraction from inside the archive.
2. pom.xml - Deep parsing with parent-POM fallback.
3. MANIFEST.MF - Parsing Implementation-Version or Bundle-Version.
4. Maven Central (SHA1) - Fallback to fetching exact GAV coordinates via SHA1 fingerprint.
5. Sonatype OSS Index - PURL validation and CVE association.
6. CIRCL HashLookup - Final fallback for file identity confirmation.

### Python
- Introspects .dist-info/METADATA and egg-info/PKG-INFO.
- Fallback: Validates package names against the PyPI API.

### Node.js
- Extrapolates exact versions from nested package.json files.
- Fallback: Queries the npm Registry API.

### Go
- Uses `go version -m` to extract deeply embedded Go module versions from compiled binaries.

### Native & OS Packages (Linux)
- Bridges the gap between files and OS registries by querying system package managers.
- Automatically supports RPM (RHEL, Oracle Linux, CentOS) and Debian (Ubuntu).

### Ruby & PHP (Composer)
- Parses local .gemspec files for Ruby.
- Pulls comprehensive dependency trees from composer.lock.

### Universal Fallbacks (For Any File)
- Nearby Version Files: Looks for VERSION, version.txt, or RELEASE files physically located next to the component.
- ELF Binary Strings: Extracts strings from native C/C++ compiled binaries looking for version-like patterns.
- Filename Parsing: Aggressive RegEx to strip noise and extract raw semantic versions from filenames.

## Requirements

* Python 3.6+
* Zero external dependencies! (Uses only the Python standard library, making it perfectly suited for strictly air-gapped or legacy servers).
* (Optional) curl, rpm, dpkg, strings, go installed on the host OS for maximum subsystem coverage.

## Usage

```bash
python3 sbom_normalizer.py input_raw_sbom.json output_clean_sbom.json
```

### Console Output
The script prints a highly detailed, live-updating progress report summarizing exactly which strategies successfully enriched components, and how many "noisy" components were filtered out.

## Deduping and Filtering
* Strips filesystem noise (paths that aren't actual software packages).
* Removes artifacts completely lacking versions (preventing irrelevant CVE noise).
* Deduplicates components based on calculated purl strings to ensure a clean, 1-to-1 Component-to-CVE mapping in Dependency-Track.
