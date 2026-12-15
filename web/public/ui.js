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
	const search = document.querySelector("input[type=search]");
	if (search)
		search.oninput = () => {
			const rows = [...document.querySelectorAll("[data-search]")];
			for (const r of rows)
				r.hidden = !r.dataset.search
					.toLocaleLowerCase(root.lang)
					.includes(search.value.toLocaleLowerCase(root.lang));
			document.querySelector("output").textContent = rows.filter(
				(r) => !r.hidden,
			).length;
		};
});
