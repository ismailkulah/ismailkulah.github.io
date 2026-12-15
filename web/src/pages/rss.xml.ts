import rss from "@astrojs/rss";
import type { APIContext } from "astro";
import type { MarkdownInstance } from "astro";
export function GET({ site }: APIContext) {
	const posts = import.meta.glob<MarkdownInstance<Record<string, string>>>(
		"../posts/*.md",
		{ eager: true },
	);
	return rss({
		site: site!,
		title: "İsmail Külah",
		description: "Blog · TR / EN",
		items: Object.entries(posts).flatMap(([file, p]) =>
			(["tr", "en"] as const).map((l) => ({
				title: p.frontmatter[l],
				pubDate: new Date(p.frontmatter.date),
				link:
					(l === "tr" ? "/" : "/en/") +
					"blog/" +
					file.split("/").pop()!.slice(0, -3) +
					"/",
			})),
		),
	});
}
