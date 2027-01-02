import { collection, photos } from "./atlas-data";
const tr = document.documentElement.lang === "tr";
const t = (a: string, b: string) => (tr ? a : b);
const all = collection(tr);
const el = (id: string) => document.getElementById("at-" + id)!;
const text = (id: string, value: string) => (el(id).textContent = value);
const press = (n: Element, selected: boolean) =>
	n.setAttribute("aria-pressed", String(selected));
const href = (id: string, url: string) =>
	((el(id) as HTMLAnchorElement).href = url);
const photo = el("photo") as HTMLImageElement,
	viewport = el("viewport"),
	frame = el("image"),
	marks = el("marks"),
	choices = el("choices"),
	body = el("body");
const tiles = Array.from(
	document.querySelectorAll<HTMLButtonElement>("[data-device]"),
);
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
let current = 0,
	side = 0,
	active = -1,
	scale = 1,
	x = 0,
	y = 0,
	drag: { x: number; y: number; id: number } | undefined;
const view = () => all[current].views[side];
const number = (i: number) => (i + 1).toString().padStart(2, "0");
function choose(i: number, center = false) {
	const p = view().pins[i];
	active = i;
	for (const buttons of [marks, choices])
		Array.from(buttons.children).forEach((b, k) => press(b, k === i));
	text("title", p.label);
	text("info", p.info);
	text("note", p.note);
	if (center && scale > 1) layout(true);
}
function layout(center = false) {
	if (!photo.naturalWidth || !photo.complete) return;
	const w = viewport.clientWidth,
		h = viewport.clientHeight;
	const factor =
		Math.min((w - 22) / photo.naturalWidth, (h - 18) / photo.naturalHeight) *
		scale;
	const width = photo.naturalWidth * factor,
		height = photo.naturalHeight * factor;
	const pin = view().pins[active];
	if (center && pin) {
		x = (0.5 - pin.x / 100) * width;
		y = (0.5 - pin.y / 100) * height;
	}
	const clamp = (n: number, a: number) => Math.max(-a, Math.min(n, a));
	x = clamp(x, Math.max(0, (width - w) / 2 + 10));
	y = clamp(y, Math.max(0, (height - h) / 2 + 10));
	frame.style.width = width + "px";
	frame.style.height = height + "px";
	frame.style.transform =
		"translate(-50%,-50%) translate(" + x + "px," + y + "px)";
	frame.style.visibility = "visible";
}
function zoom(value: number) {
	scale = Math.max(1, Math.min(4, value));
	text("reset", String(scale * 100) + "%");
	el("reset").setAttribute(
		"aria-label",
		scale * 100 + "% · " + t("Görünümü sıfırla", "Reset view"),
	);
	(el("less") as HTMLButtonElement).disabled = scale === 1;
	(el("plus") as HTMLButtonElement).disabled = scale === 4;
	viewport.classList.toggle("zoomed", scale > 1);
	if (scale === 1) x = y = 0;
	layout(scale > 1);
}
function render(flip = false) {
	const device = all[current],
		v = view(),
		meta = photos[v.photo];
	frame.getAnimations().forEach((a) => a.cancel());
	frame.style.visibility = "hidden";
	marks.replaceChildren();
	choices.replaceChildren();
	text("type", device.type);
	text("model", device.model);
	text("position", number(current) + " / " + number(all.length - 1));
	text("spec", device.spec);
	el("document").hidden = !device.link;
	if (device.link) href("document", device.link);
	href("credit", meta.file);
	text("credit", meta.by);
	href("license", meta.licenseUrl);
	text("license", meta.license);
	el("flip").hidden = device.views.length === 1;
	el("flip").querySelector("span")!.textContent = side
		? t("Üst yüz", "Top side")
		: t("Alt yüz", "Underside");
	press(el("pc"), current < 5);
	press(el("dfir"), current >= 5);
	tiles.forEach((b, i) => press(b, current === i));
	const tile = tiles[current],
		bar = tile.parentElement!;
	bar.scrollLeft =
		tile.offsetLeft - bar.offsetLeft - (bar.clientWidth - tile.offsetWidth) / 2;
	for (const [i, p] of v.pins.entries()) {
		const pin = document.createElement("button"),
			label = document.createElement("button");
		pin.style.left = p.x + "%";
		pin.style.top = p.y + "%";
		pin.textContent = number(i);
		pin.title = p.label;
		pin.setAttribute("aria-label", number(i) + " " + p.label);
		label.textContent = number(i) + "  " + p.label;
		for (const b of [pin, label]) {
			b.onclick = () => choose(i, b === label);
			b.onfocus = () => choose(i, b === label);
			b.onpointerenter = (e) => {
				if (!drag && e.pointerType === "mouse" && i !== active)
					choose(i, b === label);
			};
		}
		marks.append(pin);
		choices.append(label);
	}
	photo.alt =
		device.model +
		(device.views.length === 1
			? ""
			: side
				? t(" · alt yüz", " · underside")
				: t(" · üst yüz", " · top side"));
	photo.onload = () => {
		layout();
		if (flip && !reduced.matches)
			frame.animate([{ rotate: "y -87deg" }, { rotate: "y 0deg" }], {
				duration: 365,
				easing: "ease-out",
			});
	};
	photo.src = "/atlas/" + meta.id + ".webp";
	choose(0);
	zoom(1);
	if (device.views.length > 1) {
		const other = new Image();
		other.src = "/atlas/" + photos[device.views[1 - side].photo].id + ".webp";
	}
}
function show(i: number, hash = true) {
	current = (i + all.length) % all.length;
	side = 0;
	if (hash) history.replaceState(null, "", "#" + all[current].slug);
	render();
}
function restore() {
	const id = location.hash.slice(1);
	const i = all.findIndex((a) => a.slug === id);
	show(i < 0 ? 0 : i, false);
}
tiles.forEach((b, i) => (b.onclick = () => show(i)));
el("pc").onclick = () => show(0);
el("dfir").onclick = () => show(5);
el("prev").onclick = () => show(current - 1);
el("next").onclick = () => show(current + 1);
el("flip").onclick = () => {
	side = 1 - side;
	render(true);
};
el("points").onclick = () => {
	marks.hidden = !marks.hidden;
	press(el("points"), !marks.hidden);
};
el("plus").onclick = () => zoom(scale + 0.5);
el("less").onclick = () => zoom(scale - 0.5);
el("reset").onclick = () => zoom(1);
viewport.onpointerdown = (e) => {
	if (scale === 1 || (e.target as HTMLElement).closest("button")) return;
	viewport.setPointerCapture(e.pointerId);
	drag = { x: e.clientX - x, y: e.clientY - y, id: e.pointerId };
};
viewport.onpointermove = (e) => {
	if (
		!drag &&
		e.pointerType === "mouse" &&
		!marks.hidden &&
		!(e.target as Element).closest("button")
	) {
		const rect = frame.getBoundingClientRect();
		let distance = Math.min(65, Math.min(rect.width, rect.height) * 0.18),
			winner = active;
		view().pins.forEach((p, i) => {
			const d = Math.hypot(
				e.clientX - rect.left - (rect.width * p.x) / 100,
				e.clientY - rect.top - (rect.height * p.y) / 100,
			);
			if (d < distance) {
				distance = d;
				winner = i;
			}
		});
		if (active !== winner) choose(winner);
	}
	if (drag && drag.id === e.pointerId) {
		x = e.clientX - drag.x;
		y = e.clientY - drag.y;
		layout();
	}
};
viewport.onlostpointercapture = () => (drag = undefined);
function fullState() {
	press(
		el("full"),
		!!document.fullscreenElement || body.classList.contains("expanded"),
	);
}
document.addEventListener("fullscreenchange", fullState);
el("full").onclick = async () => {
	if (document.fullscreenElement) await document.exitFullscreen();
	else if (body.classList.contains("expanded"))
		body.classList.remove("expanded");
	else
		try {
			await body.requestFullscreen();
		} catch {
			body.classList.add("expanded");
		}
	fullState();
};
document.addEventListener("keydown", (e) => {
	if (e.key === "Escape") {
		body.classList.remove("expanded");
		fullState();
	}
});
new ResizeObserver(() => layout()).observe(viewport);
addEventListener("hashchange", restore);
restore();
const diagrams = document.getElementById("diagrams") as HTMLDetailsElement;
diagrams.ontoggle = () => {
	if (diagrams.open) import("./hardware");
};
