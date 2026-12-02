PY ?= python3
S3 = https://s3.amazonaws.com/botsdataset/botsv1/json-by-sourcetype
FILES = stream-http XmlWinEventLog-Microsoft-Windows-Sysmon-Operational stream-dns

.PHONY: data recheck sigma site test browser reproduce

# Download the three BOTS v1 exports (about 410 MB) and check their hashes.
data:
	cd data && for f in $(FILES); do [ -f botsv1.$$f.json.gz ] || curl -fsSO $(S3)/botsv1.$$f.json.gz; done && sha256sum -c SHA256SUMS

recheck: data
	$(PY) scripts/recheck_dataset.py > /dev/null

sigma:
	$(PY) scripts/validate_sigma.py

site:
	$(PY) scripts/build_site_data.py > /dev/null

test:
	$(PY) -m pytest -q tests

# Needs Node with Playwright installed globally; serves docs/ on port 8099.
browser:
	npx --yes http-server docs -p 8099 -s & sleep 2; NODE_PATH=$$(npm root -g) node tests/browser/check.js http://127.0.0.1:8099/ docs/img; s=$$?; kill %1; exit $$s

reproduce: recheck sigma site test
