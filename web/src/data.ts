export const profile = {
	name: "İsmail Külah",
	photo: "",
	linkedin: "",
	email: "",
	github: "",
	tr: { career: "", education: "", certificates: "", skills: "", pdf: "" },
	en: { career: "", education: "", certificates: "", skills: "", pdf: "" },
};
export const apps = [
	{
		id: "time",
		access: "public",
		tr: "Zaman dönüştürücü",
		en: "Time converter",
		tech: "TypeScript · Intl · UTC",
	},
] as const;
export const labels = {
	tr: [
		"Ana sayfa",
		"Hakkımda",
		"Projeler",
		"Araçlar",
		"Blog",
		"Cyber Lab",
		"İletişim",
		"Özgeçmiş",
		"Zaman dönüştürücü",
		"Proje detayı",
		"Donanım",
	],
	en: [
		"Home",
		"About",
		"Projects",
		"Tools",
		"Blog",
		"Cyber Lab",
		"Contact",
		"Résumé",
		"Time converter",
		"Project details",
		"Hardware",
	],
};
export const routes = [
	"",
	"about",
	"projects",
	"apps",
	"blog",
	"lab",
	"contact",
	"cv",
	"apps/time",
	"projects/time",
	"hardware",
];
export function convert(value: string) {
	if (!/^-?\d{1,12}$/.test(value)) return null;
	return new Date(Number(value) * 1000).toISOString();
}
