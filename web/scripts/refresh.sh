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
if ! (curl -fsSL --proto '=https' --proto-redir '=https' --max-time 60 --retry 2 https://epss.empiricalsecurity.com/epss_scores-current.csv.gz -o reports/intel/epss.csv.gz && node scripts/epss.mjs); then
  echo "::warning::EPSS unavailable. Using the dated repository snapshot."
fi
