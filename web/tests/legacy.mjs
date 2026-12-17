import { mkdirSync, writeFileSync } from "node:fs";
const aliases = {
	phishguard: "phishing",
	"phishing-analyzer": "phishing",
	"timestamp-converter": "time",
	"password-generator": "password",
	"file-hash-checker": "hash",
	"file-signature-detector": "signature",
	"url-defanger": "defang",
	"log-analyzer": "frequency",
};
const names =
	"crypto-lab crypto-lab-v2 ctf-flag-finder hash-identifier image-metadata-analyzer ip-lookup jwt-decoder mac-lookup mitre-attack-lookup redteam-toolkit regex-tester reverse-shell-gen security-headers subdomain-finder timeline-explorer universal-log-parser".split(
		" ",
	);
function redirect(path, target) {
	mkdirSync("dist/" + path.slice(0, path.lastIndexOf("/")), {
		recursive: true,
	});
	writeFileSync(
		"dist/" + path,
		'<!doctype html><html lang="tr"><meta charset="utf-8"><title>İsmail Külah</title><meta http-equiv="refresh" content="0;url=' +
			target +
			'"><main><a href="' +
			target +
			'">Devam et</a></main></html>',
	);
}
redirect("tools/index.html", "/apps/");
for (const k of [...names, ...Object.keys(aliases)]) {
	const to = aliases[k] ? "/apps/" + aliases[k] + "/" : "/apps/";
	redirect("tools/" + k + ".html", to);
	redirect("tools/" + k + "/index.html", to);
}
for (const [old, id] of Object.entries({
	hashlist: "ioc",
	gaps: "timeline",
	burst: "timeline",
})) {
	for (const lang of ["", "en/"])
		redirect(
			lang + "apps/" + old + "/index.html",
			"/" + lang + "apps/" + id + "/",
		);
}
