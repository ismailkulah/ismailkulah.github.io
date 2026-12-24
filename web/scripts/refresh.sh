#!/usr/bin/env bash
set -euo pipefail
mkdir -p reports/intel
for domain in enterprise mobile ics
do
  curl --proto '=https' --proto-redir '=https' --retry 3 -fsSL "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/$domain-attack/$domain-attack.json" -o "reports/intel/$domain.json"
done
curl --proto '=https' --proto-redir '=https' --retry 3 -fsSL https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json -o reports/intel/kev.json
if test -d reports/intel/sigma/.git
then
  git -C reports/intel/sigma pull --ff-only
else
  git clone --depth=1 --filter=blob:none --sparse https://github.com/SigmaHQ/sigma.git reports/intel/sigma
  git -C reports/intel/sigma sparse-checkout set rules
fi
node scripts/index-detections.mjs
curl -fsSL --proto '=https' --proto-redir '=https' --max-time 90 --retry 3 https://epss.empiricalsecurity.com/epss_scores-current.csv.gz -o reports/intel/epss.csv.gz
node scripts/epss.mjs
year=$(date -u +%Y)
for tag in $(seq 2002 "$year") modified; do
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --max-time 300 "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-$tag.json.gz" -o "reports/intel/$tag.gz"
done
curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --max-time 150 'https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev' -o reports/intel/nvdkev.json
node --max-old-space-size=5120 scripts/vic.mjs
