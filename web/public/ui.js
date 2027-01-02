const root = document.documentElement;
try {
	root.dataset.theme = localStorage.theme || "";
} catch {}
addEventListener("DOMContentLoaded", () => {
	document.querySelector("#theme").onclick = () => {
		const dark = getComputedStyle(root).colorScheme === "dark";
		root.dataset.theme = dark ? "light" : "dark";
		try {
			localStorage.theme = root.dataset.theme;
		} catch {}
	};
	document.querySelector("#menu").onclick = (e) =>
		e.currentTarget.setAttribute(
			"aria-expanded",
			String(document.querySelector("nav").classList.toggle("open")),
		);
	document.querySelector("#print")?.addEventListener("click", () => print());
	const search = document.querySelector("label:has(output) input[type=search]");
	const fold = (s) =>
		s
			.toLowerCase()
			.normalize("NFD")
			.replace(/[\u0300-\u036f]/g, "")
			.replaceAll("ı", "i")
			.trim();
	let group = "";
	const buttons = document.querySelectorAll("[data-group]");
	for (const btn of buttons)
		btn.onclick = () => {
			group = btn.dataset.group;
			for (const b of buttons)
				b.setAttribute("aria-pressed", String(b === btn));
			search.oninput();
		};
	if (search)
		search.oninput = () => {
			const rows = [...document.querySelectorAll("[data-search]")];
			for (const r of rows)
				r.hidden =
					Boolean(
						group &&
							(group === "Lab"
								? !["Hack The Box", "TryHackMe", "CyberDefenders"].includes(
										r.dataset.groupId,
									)
								: group !== r.dataset.groupId),
					) || !fold(r.dataset.search).includes(fold(search.value));
			document.querySelector("output").textContent = rows.filter(
				(r) => !r.hidden,
			).length;
		};
	const preset = [...buttons].find(
		(b) => b.dataset.group === location.hash.slice(1),
	);
	if (preset && location.hash) preset.click();
	for (const node of document.querySelectorAll(".qa details")) {
		node.addEventListener("toggle", () => {
			node.querySelector("summary").textContent =
				node.closest("[lang]").lang === "tr"
					? node.open
						? "Cevabı gizle"
						: "Cevabı göster"
					: node.open
						? "Hide answer"
						: "Show answer";
		});
	}
});
