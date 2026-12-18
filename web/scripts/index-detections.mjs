import { lstatSync, readFileSync, writeFileSync, readdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { parse } from "yaml";
const root = "reports/intel/";
const read = (f) => readFileSync(root + f, "utf8");
const revision = execFileSync(
	"git",
	["-C", root + "sigma", "rev-parse", "HEAD"],
	{ encoding: "utf8" },
).trim();
const rules = [];
for (const path of readdirSync(root + "sigma/rules", {
	recursive: true,
}).sort()) {
	if (!path.endsWith(".yml")) continue;
	if(!/^[a-zA-Z0-9_./-]+$/.test(path)||path.includes('..')||!lstatSync(root+'sigma/rules/'+path).isFile())throw Error('Unsafe path')
const r = parse(read("sigma/rules/" + path),{maxAliasCount:0});
	const ids = (r.tags || [])
		.filter((x) => /^attack\.t\d{4}(\.\d{3})?$/i.test(x))
		.map((x) => x.slice(7).toUpperCase());
	if (!ids.length || ["deprecated", "unsupported"].includes(r.status)) continue;
	rules.push({
		ids,
		title: r.title,
		path,
		level: r.level,
		status: r.status,
		source: Object.values(r.logsource || {}).join(" · "),
		author: r.author,
	});
}
const matrices = [];
function brief(s = "") {
	return s
		.trim()
		.replace(/\(Citation:[^)]+\)/g, "")
		.replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
		.replace(/<[^>]+>/g, "")
		.split(/(?<=\.)\s+|\n/)[0]
		.slice(0, 450);
}
for (const domain of ["enterprise", "mobile", "ics"]) {
	const all = JSON.parse(read(domain + ".json")).objects;
	const refs = new Map(
		all
			.filter((x) => x.type === "attack-pattern")
			.map((x) => [x.id, x.external_references[0].external_id]),
	);
	const aliases = all
		.filter(
			(x) =>
				x.relationship_type === "revoked-by" &&
				refs.has(x.source_ref) &&
				refs.has(x.target_ref),
		)
		.map((x) => [refs.get(x.source_ref), refs.get(x.target_ref)]);
	const list = all.filter((x) => !x.revoked && !x.x_mitre_deprecated);
	const byId = new Map(list.map((x) => [x.id, x]));
	const base = (x) => ({
		id: x.external_references[0].external_id,
		name: x.name,
		summary: brief(x.description),
	});
	const tactics = list
		.find((x) => x.type === "x-mitre-matrix")
		.tactic_refs.map((k) => byId.get(k))
		.filter(Boolean)
		.map((x) => ({ ...base(x), key: x.x_mitre_shortname }));
	const techniques = list
		.filter((x) => x.type === "attack-pattern")
		.map((x) => {
			const links = list
				.filter(
					(y) =>
						y.target_ref === x.id &&
						["uses", "mitigates"].includes(y.relationship_type),
				)
				.map((y) => byId.get(y.source_ref))
				.filter(
					(y) =>
						y &&
						["intrusion-set", "malware", "tool", "course-of-action"].includes(
							y.type,
						),
				)
				.map((y) => [y.type, y.name, y.external_references[0]?.external_id])
				.filter((y) => y[2]);
			const strategies = list
				.filter(
					(y) => y.relationship_type === "detects" && y.target_ref === x.id,
				)
				.map((y) => byId.get(y.source_ref))
				.filter(Boolean);
			const analytics = strategies
				.flatMap((y) => y.x_mitre_analytic_refs || [])
				.map((k) => byId.get(k))
				.filter(Boolean)
				.map((y) => ({
					...base(y),
					logs: (y.x_mitre_log_source_references || []).map((z) =>
						[z.name, z.channel].filter(Boolean).join(" · "),
					),
				}));
			return {
				...base(x),
				links,
				aliases: aliases.filter((a) => a[1] === base(x).id).map((a) => a[0]),
				platforms: x.x_mitre_platforms || [],
				phases: x.kill_chain_phases.map((p) => p.phase_name),
				analytics,
			};
		})
		.sort((a, b) => a.id.localeCompare(b.id));
	matrices.push({
		domain,
		version: list[0].x_mitre_version,
		tactics,
		techniques,
	});
	console.log(
		domain,
		tactics.length,
		techniques.length,
		techniques.filter((t) => t.analytics.length).length,
	);
}
const ids = new Set(
	matrices.flatMap((m) => m.techniques.flatMap((t) => [t.id, ...t.aliases])),
);
const mapped = rules.filter((r) => r.ids.some((id) => ids.has(id)));
console.log(mapped.length);
const previous=JSON.parse(readFileSync("src/detection/index.json","utf8"));
const baseline=JSON.parse(readFileSync("src/workspace/rules.json","utf8"));
const changes=[];
const old=new Map(baseline.map((yaml,i)=>[parse(yaml,{maxAliasCount:0}).id||previous.rules[i].path,i]));
for(const [i,r] of mapped.entries()){
 const yaml=read("sigma/rules/"+r.path);
 const id=parse(yaml,{maxAliasCount:0}).id||r.path;
 const j=old.get(id);
 if(j===undefined)changes.push({i,title:r.title,before:""});
 else if(yaml!==baseline[j])changes.push({i,title:r.title,before:baseline[j]});
 old.delete(id);
}
for(const j of old.values())changes.push({i:-1,title:previous.rules[j].title,before:baseline[j]});
writeFileSync("src/workspace/history.json",JSON.stringify({from:previous.revision,to:revision,changes}));
writeFileSync(
	"src/detection/index.json",
	JSON.stringify({ matrices, rules: mapped, revision }),
);

if (mapped.length < 2500 || matrices.length !== 3)
	throw Error("Incomplete dataset");
writeFileSync(
	"src/workspace/rules.json",
	JSON.stringify(mapped.map((r) => read("sigma/rules/" + r.path))),
);
const kev = JSON.parse(read("kev.json"));
if (kev.count < 1000 || kev.vulnerabilities.length !== kev.count)
	throw Error("KEV");
writeFileSync(
	"src/workspace/kev.json",
	JSON.stringify({
		date: kev.catalogVersion,
		items: kev.vulnerabilities.map((v) => [
			v.cveID,
			v.vendorProject,
			v.product,
			v.vulnerabilityName,
			v.dateAdded,
			v.requiredAction,
			v.knownRansomwareCampaignUse,
		]),
	}),
);
