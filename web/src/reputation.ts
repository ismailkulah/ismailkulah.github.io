import { normalize } from "./workspace/intel";
let active: AbortController | undefined;
const tr = document.documentElement.lang === "tr";
const t = (a: string, b: string) => (tr ? a : b);
const get = (id: string) => document.getElementById("rep-" + id)!;
export function reputation(values: string[]) {
	active?.abort();
	const list = get("list"),
		out = get("out"),
		run = get("run") as HTMLButtonElement,
		test = get("test") as HTMLButtonElement;
	list.replaceChildren();
	out.replaceChildren();
	const names = new Set<string>();
	for (const v of values) {
		let i = normalize(v);
		if (i?.kind === "URL") i = normalize(i.parent);
		if (i?.kind === "DNS" && i.external) names.add(i.value);
	}
	const boxes: HTMLInputElement[] = [];
	const selected = () => boxes.filter((b) => b.checked).map((b) => b.value);
	function update() {
		const count = selected().length;
		run.disabled = !count || count > 10;
		for (const box of boxes) box.disabled = count >= 10 && !box.checked;
	}
	list.append(
		names.size
			? t("En fazla 10 ad seç", "Select up to 10 names")
			: t("Sorgulanabilir genel alan adı yok.", "No eligible public domain."),
	);
	for (const name of names) {
		const label = document.createElement("label"),
			b = document.createElement("input");
		b.type = "checkbox";
		b.value = name;
		b.onchange = update;
		boxes.push(b);
		label.append(b, name);
		list.append(label);
	}
	test.disabled = false;
	update();
	async function check(batch: string[]) {
		if (!batch.length || batch.length > 10) return;
		const controller = new AbortController();
		active = controller;
		run.disabled = test.disabled = true;
		for (const box of boxes) box.disabled = true;
		out.replaceChildren();
		for (const name of batch) {
			if (controller.signal.aborted) return;
			const line = document.createElement("div");
			out.append(line);
			line.textContent = name + " …";
			let result = t("— Sonuç alınamadı", "— Unavailable");
			try {
				const response = await fetch(
					"https://security.cloudflare-dns.com/dns-query?name=" +
						encodeURIComponent(name) +
						"&type=A",
					{
						headers: { Accept: "application/dns-json" },
						credentials: "omit",
						referrerPolicy: "no-referrer",
						redirect: "error",
						cache: "no-store",
						signal: AbortSignal.any([
							controller.signal,
							AbortSignal.timeout(5000),
						]),
					},
				);
				if (!response.ok) throw Error();
				const data = await response.json();
				if (
					data.Status === 0 &&
					!data.TC &&
					data.Question?.[0]?.name?.replace(/\.$/, "") === name
				) {
					const answers = (data.Answer ?? [])
						.filter((a: { type: number }) => a.type === 1)
						.map((a: { data: string }) => a.data);
					if (answers.includes("0.0.0.0")) {
						if (data.Comment?.some((s: string) => s.includes("EDE(16)"))) {
							result = t(
								"90/100 · DNS filtresi engelledi",
								"90/100 · DNS filtered",
							);
							line.className = "blocked";
						} else
							result = t(
								"— Sıfır adres, engel doğrulanamadı",
								"— Zero address, filter unconfirmed",
							);
					} else if (answers.length)
						result = t("0/100 · Engel sinyali yok", "0/100 · No block signal");
				} else if (data.Status === 3) result = "— NXDOMAIN";
			} catch {
				/* Missing answers never count as clean. */
			}
			if (controller.signal.aborted) return;
			line.textContent =
				name + " · " + result + " · " + new Date().toLocaleTimeString();
		}
		test.disabled = false;
		update();
	}
	run.onclick = () => check(selected());
	test.onclick = () => check(["malware.testcategory.com"]);
}
