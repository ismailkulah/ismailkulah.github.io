import * as T from "three";
import { SVGRenderer } from "three/addons/renderers/SVGRenderer.js";
const t = (a: string, b: string) =>
	document.documentElement.lang === "tr" ? a : b;
const el = (id: string) => document.getElementById("hw-" + id)!;
const pc = [
	[
		"CPU",
		"İşlemci komutları yürütür. Çekirdekler farklı iş parçacıklarını paralel işleyebilir.",
		"The processor executes instructions. Multiple cores can run threads in parallel.",
		"Süreç yükünü zaman çizelgesindeki süreç başlatma kayıtlarıyla karşılaştır.",
		"Compare load peaks with process creation events.",
	],
	[
		"RAM",
		"Çalışan programların ve işletim sisteminin etkin verisini geçici olarak tutar.",
		"Holds active program and operating system data in volatile memory.",
		"Güç kesilince içerik kaybolabilir. Bellek edinimi kararı için vaka prosedürünü izle.",
		"Power loss can destroy volatile data. Follow the case procedure for acquisition.",
	],
	[
		"M.2 NVMe",
		"PCIe üzerinden bağlı kalıcı depolama. M.2 fiziksel biçimdir, her M.2 sürücü NVMe değildir.",
		"Persistent storage over PCIe. M.2 is a form factor and can also carry SATA.",
		"Arayüzü ve adaptör desteğini doğrula. TRIM, silinmiş verinin geri kazanımını sınırlayabilir.",
		"Verify adapter and protocol support. TRIM may limit deleted data recovery.",
	],
	[
		"GPU",
		"Grafik işlemcisi görüntü hesaplamalarını paralel yürütür ve kendi belleğini kullanabilir.",
		"Parallel processor for graphics workloads, often with dedicated memory.",
		"Görüntü belleği standart bir disk imajına dahil olmaz.",
		"A disk image does not capture graphics memory.",
	],
	[
		"UEFI / SPI",
		"SPI flash yongası platformun açılış ürün yazılımını barındırabilir.",
		"SPI flash can store boot firmware.",
		"Sürüm ve kart modelini kaydet. Disk kopyası kartın firmware içeriğini korumaz.",
		"Record the board and firmware versions. A disk copy does not preserve motherboard firmware.",
	],
	[
		"ATX 24-pin",
		"Güç kaynağı ile ana kart arasındaki ana besleme bağlantısıdır.",
		"Main power connector between the PSU and motherboard.",
		"Canlı bir sistemde güç değişikliklerini vaka planına göre değerlendir.",
		"Assess power changes on a live system against your evidence plan.",
	],
	[
		"Ethernet",
		"Kablolu ağ bağlantısı sağlar. Denetleyici çerçeveleri işler.",
		"Wired network interface. Its controller handles frames.",
		"Port, VLAN ve cihaz kayıtlarını karşılaştır. Tek başına MAC adresi kullanıcıyı göstermez.",
		"Compare switch port, VLAN and device logs. A MAC address alone does not identify a user.",
	],
];
const source = [
	"SOURCE",
	"Kaynak medya bu girişe bağlanır. Arabirim, diskin komut kümesiyle uyumlu olmalıdır.",
	"Evidence media connects here. The interface must support its command set.",
	"Seri numarası, kapasite ve bağlantı tipini tutanağa ekle.",
	"Record serial number, capacity and interface.",
];
const control = [
	"WRITE BLOCK",
	"Kaynağa giden yazma isteklerini engellemeye yönelik denetleyicidir.",
	"Controller designed to block write requests directed at source media.",
	"Gösterge tek başına yeterli değildir. Modeli ve firmware sürümünü doğrulanmış test sonuçlarıyla karşılaştır.",
	"An indicator alone is insufficient. Check validated results for the model and firmware.",
];
const power = [
	"DC IN",
	"Cihazın ve uyumlu modellerde kaynak diskin güç girişidir.",
	"Powers the device and, on compatible models, source media.",
	"Üreticinin besleme ve bağlantı sırası talimatlarını takip et.",
	"Follow the manufacturer's power and connection sequence.",
];
const blocker = [
	source,
	control,
	[
		"HOST USB",
		"İnceleme bilgisayarına okuma yolu sağlar.",
		"Provides a read path to the examiner workstation.",
		"Ana bilgisayarda görünen disk kimliğini kaynak etiketiyle karşılaştır.",
		"Match the disk identity shown on the host to the source label.",
	],
	power,
];
const imager = [
	source,
	control,
	[
		"DESTINATION",
		"İmaj dosyasının yazıldığı ayrı hedef depolama bağlantısı.",
		"Separate destination for the acquired image.",
		"Kaynak ve hedefi seri numaralarıyla ayır. Kullanılabilir alanı kontrol et.",
		"Distinguish source and destination by serial number. Check free space.",
	],
	power,
	[
		"VERIFY",
		"Edinim ve doğrulama özetlerini karşılaştırma ekranı.",
		"Compares acquisition and verification digests.",
		"Algoritma, kapsam, okuma hataları ve sonuçları birlikte sakla. Eşleşme tek başına eksiksiz edinimi kanıtlamaz.",
		"Retain the algorithm, scope, read errors and results. Matching hashes alone do not prove completeness.",
	],
];
const models = [pc, blocker, imager],
	stage = el("stage"),
	angle = el("angle") as HTMLInputElement;
const scene = new T.Scene(),
	root = new T.Group(),
	camera = new T.OrthographicCamera(-5, 5, 5, -5, 0.1, 100);
let renderer: T.WebGLRenderer | SVGRenderer;
try {
	renderer = new T.WebGLRenderer({ alpha: true, antialias: true });
	renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
} catch {
	renderer = new SVGRenderer();
}
stage.append(renderer.domElement);
camera.position.z = 20;
const light = new T.DirectionalLight(0xffffff, 2.3);
light.position.set(-3, 6, 7);
scene.add(root, new T.AmbientLight(0xddeeff, 1.5), light);
let model = 0,
	active = -1,
	drag = false,
	x = 0,
	y = 0,
	spin = false,
	moved = false;
const ray = new T.Raycaster(),
	pointer = new T.Vector2();
const draw = () => renderer.render(scene, camera);
const meshes: T.Mesh<T.BufferGeometry, T.MeshLambertMaterial>[] = [];
function part(
	i: number,
	c: number,
	x: number,
	y: number,
	z: number,
	w: number,
	h: number,
	d: number,
	round = false,
) {
	const g = round
		? new T.CylinderGeometry(w / 2, w / 2, d, 28).rotateX(Math.PI / 2)
		: new T.BoxGeometry(w, h, d);
	const m = new T.Mesh(g, new T.MeshLambertMaterial({ color: c }));
	m.position.set(x, y, z);
	m.userData.i = i;
	meshes.push(m);
	root.add(m);
	return m;
}
function select(i: number) {
	if (i < 0 || active === i) return;
	active = i;
	const [name, a, b, c, d] = models[model][i];
	el("index").textContent =
		"COMPONENT   /   0" + (i + 1) + "   —   0" + models[model].length;
	el("title").textContent = name;
	el("body").textContent = t(a, b);
	el("note").textContent = t(c, d);
	Array.from(el("parts").children).forEach((n, j) =>
		n.setAttribute("aria-pressed", String(i === j)),
	);
	for (const m of meshes)
		m.material.emissive.setHex(m.userData.i === i ? 0x006b5a : 0);
	draw();
}
const steel = 0x8aa5bf,
	black = 0x17243a,
	gold = 0xe6ad57,
	mint = 0x36ecc3;
function reset() {
	root.rotation.set(-0.33, -0.3, -0.09, "YXZ");
	angle.value = "-17";
	draw();
}
function build(j: number) {
	model = j;
	active = -1;
	for (const m of meshes) {
		m.geometry.dispose();
		m.material.dispose();
	}
	meshes.length = 0;
	root.clear();
	Array.from(el("models").children).forEach((b, i) =>
		b.setAttribute("aria-pressed", String(i === j)),
	);
	el("parts").replaceChildren();
	models[j].forEach(([name], i) => {
		const b = document.createElement("button");
		b.textContent = name;
		b.onclick = () => {
			pause();
			reset();
			select(i);
		};
		el("parts").append(b);
	});
	if (!j) {
		part(-1, 0x104d53, 0, 0, 0, 7.4, 6.9, 0.18);
		for (const s of [-1, 1])
			for (const k of [-1, 1])
				part(-1, gold, 3.43 * s, 3.18 * k, 0.1, 0.22, 0.22, 0.04, true);
		for (let i = 0; i < 10; i++) {
			part(-1, 0x378078, -0.6, 2.2 + i * 0.07, 0.11, 4, 0.024, 0.01);
			part(-1, steel, -2.12, 0.15 + i * 0.24, 0.25, 0.16, 0.16, 0.3, true);
			part(-1, black, -2.48, 0.15 + i * 0.24, 0.19, 0.31, 0.2, 0.2);
		}
		part(0, black, -0.6, 1, 0.23, 2.38, 2.24, 0.26);
		part(0, steel, -0.6, 1, 0.39, 2.03, 1.95, 0.17);
		part(0, 0xcddde8, -0.6, 1, 0.51, 1.63, 1.58, 0.09);
		for (let i = 0; i < 4; i++) {
			const x = 1.13 + i * 0.4;
			part(1, black, x, 1.1, 0.21, 0.26, 3.89, 0.25);
			part(1, i % 2 ? 0x3274ac : 0x2f8c88, x, 1.1, 0.65, 0.13, 3.66, 0.92);
			part(1, mint, x, 1.1, 1.14, 0.16, 3.7, 0.08);
		}
		part(2, 0x225d8f, -0.65, -0.62, 0.22, 2.77, 0.72, 0.18);
		for (let i = 0; i < 3; i++)
			part(2, black, -1.46 + i * 0.71, -0.62, 0.36, 0.56, 0.52, 0.11);
		part(2, steel, 0.56, -0.62, 0.34, 0.17, 0.17, 0.09, true);
		part(3, 0x334961, -0.43, -2.16, 0.58, 5.66, 1.72, 0.96);
		for (const cx of [-1.75, 0.85]) {
			part(3, black, cx, -2.16, 1.1, 1.53, 1.53, 0.12, true);
			for (let i = 0; i < 10; i++) {
				const a = (i * Math.PI) / 5;
				part(
					3,
					0x526c85,
					cx + 0.46 * Math.cos(a),
					-2.16 + 0.46 * Math.sin(a),
					1.19,
					0.51,
					0.16,
					0.08,
				).rotation.z = a + 0.42;
			}
			part(3, steel, cx, -2.16, 1.24, 0.38, 0.38, 0.12, true);
		}
		part(4, black, 3, -2, 0.28, 0.83, 0.93, 0.38);
		for (const k of [-1, 1])
			for (let i = 0; i < 4; i++)
				part(4, gold, 3 + k * 0.46, -2.3 + i * 0.2, 0.23, 0.17, 0.08, 0.11);
		part(5, black, 3.13, 1, 0.4, 0.7, 3, 0.65);
		for (let i = 0; i < 12; i++)
			for (const x of [3, 3.26])
				part(5, gold, x, -0.33 + i * 0.24, 0.74, 0.12, 0.12, 0.04);
		part(6, steel, -3.24, 2, 0.55, 1, 1.13, 1);
		part(6, black, -3.24, 2, 1.07, 0.74, 0.72, 0.09);
		for (let i = 0; i < 7; i++)
			part(6, gold, -3.5 + i * 0.085, 2.16, 1.12, 0.04, 0.21, 0.02);
	} else {
		const h = j === 1 ? 3.8 : 5.1;
		part(-1, 0x344960, 0, 0, 0, 7.56, h, 1.68);
		part(-1, black, 0, 0, 0.88, 7.12, h - 0.36, 0.13);
		for (const k of [-1, 1]) {
			part(-1, 0x59728c, k * 3.66, 0, 0, 0.25, h + 0.02, 1.76);
			for (let i = 0; i < 8; i++)
				part(-1, black, k * 3.8, -1.28 + i * 0.36, 0, 0.08, 0.19, 1.3);
		}
		for (const k of [-1, 1]) {
			const n = k < 0 ? 0 : 2,
				x = k * 2.48;
			part(n, steel, x, -0.32, 1.08, 1.68, 0.88, 0.38);
			part(n, 0x090f1b, x, -0.32, 1.29, 1.48, 0.57, 0.07);
			for (let i = 0; i < 11; i++)
				part(n, gold, x - 0.59 + i * 0.118, -0.37, 1.34, 0.06, 0.2, 0.04);
			part(n, k < 0 ? 0xf5964e : mint, x, 0.48, 1, 0.95, 0.1, 0.1);
		}
		part(1, 0x426078, 0, -0.34, 1.03, 2.06, 1.17, 0.21);
		part(1, mint, 0, -0.34, 1.18, 0.45, 0.45, 0.14, true);
		part(3, steel, 2.95, h / 2 - 0.58, 1.04, 0.59, 0.59, 0.24, true);
		part(3, black, 2.95, h / 2 - 0.58, 1.2, 0.34, 0.34, 0.12, true);
		for (let i = 0; i < 20; i++)
			part(-1, 0x52657a, -2.8 + i * 0.29, -h / 2 + 0.58, 1, 0.12, 0.36, 0.05);
		if (j === 2) {
			part(4, 0x071421, 0, 1.23, 1.07, 4.44, 1.35, 0.18);
			for (let i = 0; i < 16; i++)
				part(
					4,
					i < 13 ? mint : 0x2c4359,
					-1.9 + i * 0.25,
					1.25,
					1.2,
					0.17,
					0.44,
					0.05,
				);
		}
	}
	reset();
	select(0);
}
function resize() {
	if (!stage.clientWidth || !stage.clientHeight) return;
	const w = stage.clientWidth,
		h = stage.clientHeight,
		scale = 5.3 * Math.max(1, h / w);
	camera.left = (-scale * w) / h;
	camera.right = -camera.left;
	camera.top = scale;
	camera.bottom = -scale;
	camera.updateProjectionMatrix();
	renderer.setSize(w, h);
	draw();
}
new ResizeObserver(resize).observe(stage);
function pick(e: PointerEvent) {
	const b = stage.getBoundingClientRect();
	pointer.set(
		((e.clientX - b.left) / b.width) * 2 - 1,
		1 - ((e.clientY - b.top) / b.height) * 2,
	);
	ray.setFromCamera(pointer, camera);
	const a = ray.intersectObjects(meshes, false)[0];
	if (a) select(a.object.userData.i);
}
let frameId = 0;
function pause() {
	cancelAnimationFrame(frameId);
	spin = false;
	el("spin").setAttribute("aria-pressed", "false");
	el("spin").textContent = t("Döndür", "Rotate");
}
stage.onpointerdown = (e) => {
	pause();
	drag = true;
	moved = false;
	x = e.clientX;
	y = e.clientY;
	stage.setPointerCapture(e.pointerId);
};
function sync() {
	angle.value = String(
		Math.round(
			(Math.atan2(Math.sin(root.rotation.y), Math.cos(root.rotation.y)) * 180) /
				Math.PI,
		),
	);
	draw();
}
stage.onpointermove = (e) => {
	if (!drag) {
		if (!spin) pick(e);
		return;
	}
	moved = true;
	root.rotation.y += (e.clientX - x) * 0.012;
	root.rotation.x += (e.clientY - y) * 0.012;
	x = e.clientX;
	y = e.clientY;
	sync();
};
stage.onpointerup = (e) => {
	drag = false;
	if (!moved) pick(e);
};
stage.onpointercancel = () => {
	drag = false;
};
angle.oninput = () => {
	pause();
	root.rotation.y = (Number(angle.value) * Math.PI) / 180;
	draw();
};
el("home").onclick = () => {
	pause();
	reset();
};
el("spin").onclick = () => {
	if (spin) return pause();
	spin = true;
	frameId = requestAnimationFrame(frame);
	el("spin").setAttribute("aria-pressed", "true");
	el("spin").textContent = t("Durdur", "Pause");
};
function frame() {
	if (!spin) return;
	root.rotation.y += 0.008;
	sync();
	frameId = requestAnimationFrame(frame);
}
[
	t("Anakart", "Motherboard"),
	t("Yazma engelleyici", "Write blocker"),
	t("Adli imaj cihazı", "Forensic imager"),
].forEach((name, i) => {
	const b = document.createElement("button");
	b.textContent = name;
	b.onclick = () => {
		pause();
		build(i);
	};
	el("models").append(b);
});
build(0);
resize();

document.getElementById("diagrams")?.addEventListener("toggle", () => {
	if (!stage.clientWidth) pause();
	else resize();
});
