"""Index technique metadata only. No test commands or detection bodies."""
import csv, datetime, json, re, sys, tarfile
from pathlib import Path
tests, rules = {}, []
with open(sys.argv[1],encoding='utf-8-sig') as f:
    for row in csv.DictReader(f):
        tid, guid = row['Technique #'], row['Test GUID']
        if re.fullmatch(r'T\d{4}(?:\.\d{3})?',tid) and re.fullmatch('[a-fA-F0-9-]{36}',guid):
            tests.setdefault(tid,{})[guid]=row['Test Name'][:180]
with tarfile.open(sys.argv[2],'r|gz') as arc:
    for file in arc:
        if not file.isfile() or file.size>500000:continue
        path=file.name.partition('/')[2]
        if not re.fullmatch('detections/[a-z0-9_/-]+[.]yml',path):continue
        raw=arc.extractfile(file).read().decode()
        title=re.search(r'^name:\s*([^\n]+)',raw,re.M)
        tags=re.search(r'^mitre_attack_id:\s*\n((?:[ \t]+- T\d{4}(?:\.\d{3})?[ \t]*\n)+)',raw,re.M)
        if not (tags and title and re.search('^status: production',raw,re.M)):continue
        rules.append(dict(title=title[1].strip().strip("'\""),path=path,ids=re.findall(r'T\d{4}(?:\.\d{3})?',tags[1])))
if len(rules)<900 or len(tests)<200:raise ValueError('Incomplete metadata')
print(len(rules),sum(map(len,tests.values())))
Path('src/detection/map.json').write_text(json.dumps(dict(date=str(datetime.datetime.now(datetime.timezone.utc).date()),tests=tests,rules=rules),separators=(',',':')))

