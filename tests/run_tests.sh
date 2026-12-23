#!/usr/bin/env bash
# ShadowPath test suite - Naif Nasser Aldossari
set -u
cd "$(dirname "$0")/.."

BIN=./shadowpath
SAMPLE=samples/enterprise_topology.json
HARDENED=samples/hardened_topology.json
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0

ok()   { pass=$((pass + 1)); printf '  [PASS] %s\n' "$1"; }
bad()  { fail=$((fail + 1)); printf '  [FAIL] %s\n' "$1"; }
check() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }

echo "ShadowPath tests"
echo "----------------"

# 1. clean build with warnings enabled
make clean >/dev/null
if make 2>"$TMP/build.log" >/dev/null && [ -x "$BIN" ]; then
    if grep -qi 'warning' "$TMP/build.log"; then bad "build without warnings"; cat "$TMP/build.log"; else ok "build without warnings (g++ -O3 -std=c++17 -Wall -Wextra -Wpedantic)"; fi
else
    bad "build"; cat "$TMP/build.log"
fi

# 2. version
check "--version prints ShadowPath 1.0.0" "[ \"$($BIN --version)\" = 'ShadowPath 1.0.0' ]"

# 3. kill-chain discovery
$BIN --input "$SAMPLE" --no-color > "$TMP/out.txt"
check "kill-chain section is printed" "grep -q 'Shortest Kill-Chains' $TMP/out.txt"
check "finds the helpdesk -> legacy-jump -> ci-runner -> dc01 kill-chain" "grep -q 'helpdesk-ws -> legacy-jump -> ci-runner -> dc01' $TMP/out.txt"
check "kill-chains carry MITRE ATT&CK technique IDs" "grep -Eq 'T1[0-9]{3}' $TMP/out.txt"
check "reports 19 simple attack paths" "grep -q 'Attack paths : 19 simple paths' $TMP/out.txt"
check "blast-radius table marks legacy-jump CRITICAL" "grep -Eq '^  legacy-jump .*CRITICAL' $TMP/out.txt"
check "shadow-trust section reports vendor-vpn -> legacy-jump path" "grep -q '\[SHADOW\] #1  vendor-vpn -> legacy-jump' $TMP/out.txt"

# 4. entry / crown overrides
$BIN --input "$SAMPLE" --entry dmz-web --crown core-pg-db --no-color > "$TMP/dmz.txt"
check "--entry/--crown restrict the analysis" "grep -q 'Entry points : dmz-web' $TMP/dmz.txt && grep -q 'Crown jewels : core-pg-db' $TMP/dmz.txt"

# 5. remediation cuts 100% of paths and matches the exact min-cut
$BIN --input "$SAMPLE" --remediate --json > "$TMP/rem.json"
check "--remediate --json is valid JSON" "python3 -m json.tool $TMP/rem.json"
check "exact min-cut is 3" "python3 -c \"import json;d=json.load(open('$TMP/rem.json'));assert d['remediation']['min_cut']==3\""
check "3 choke points selected" "python3 -c \"import json;d=json.load(open('$TMP/rem.json'));assert len(d['remediation']['choke_points'])==3\""
check "remediation leaves 0 attack paths (100% cut)" "python3 -c \"import json;d=json.load(open('$TMP/rem.json'));r=d['remediation'];assert r['paths_before']==19 and r['paths_after']==0 and r['verified_isolated']\""
check "greedy selection matches exact min-cut" "python3 -c \"import json;d=json.load(open('$TMP/rem.json'));assert d['remediation']['matches_exact_min_cut']\""
$BIN --input "$SAMPLE" --remediate --no-color > "$TMP/rem.txt"
check "text output confirms 100.0% of attack paths cut" "grep -q 'cuts 100.0% of attack paths' $TMP/rem.txt"

# 6. plain --json parses cleanly
$BIN --input "$SAMPLE" --json > "$TMP/plain.json"
check "--json output parses with python3 -m json.tool" "python3 -m json.tool $TMP/plain.json"
check "--json contains kill chains, blast radius and shadow trust" "python3 -c \"import json;d=json.load(open('$TMP/plain.json'));assert d['kill_chains'] and d['blast_radius'] and d['shadow_trust']\""

# 7. hardened graph has no paths
$BIN --input "$HARDENED" --remediate --no-color > "$TMP/hard.txt"
check "hardened topology reports no kill-chain" "grep -q 'No kill-chain found' $TMP/hard.txt"
check "hardened topology reports 0 attack paths" "grep -q 'Attack paths : 0 simple paths' $TMP/hard.txt"
$BIN --input "$HARDENED" --json > "$TMP/hard.json"
check "hardened JSON reports 0 paths and min-cut 0" "python3 -m json.tool $TMP/hard.json && python3 -c \"import json;d=json.load(open('$TMP/hard.json'));assert d['attack_paths']==0 and d['remediation']['min_cut']==0\""

# 8. error handling
$BIN --input does-not-exist.json >/dev/null 2>&1; rc=$?
check "missing input file exits with code 1" "[ $rc -eq 1 ]"
echo '{"nodes": [' > "$TMP/broken.json"
$BIN --input "$TMP/broken.json" >/dev/null 2>&1; rc=$?
check "malformed JSON exits with code 1" "[ $rc -eq 1 ]"
$BIN --input "$SAMPLE" --entry ghost >/dev/null 2>&1; rc=$?
check "unknown --entry node exits with code 1" "[ $rc -eq 1 ]"
$BIN --nope >/dev/null 2>&1; rc=$?
check "unknown option exits with code 2" "[ $rc -eq 2 ]"

echo "----------------"
echo "Passed: $pass  Failed: $fail"
[ "$fail" -eq 0 ]
