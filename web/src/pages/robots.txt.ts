import type { APIContext } from "astro";
export function GET({ site }: APIContext) {
	return new Response(
		"User-agent: *\nAllow: /\nSitemap: " + site + "sitemap-index.xml",
	);
}
