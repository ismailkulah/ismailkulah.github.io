import { defineConfig } from "astro/config";
import sitemap from "@astrojs/sitemap";
export default defineConfig({
	vite: { build: { assetsInlineLimit: 0 } },
	site: process.env.SITE_URL || "https://ismailkulah.github.io",
	integrations: [sitemap()],
	build: { inlineStylesheets: "never" },
});
