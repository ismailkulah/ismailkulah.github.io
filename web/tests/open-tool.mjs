export async function openTool(page, name) {
	const item = page.locator(`[data-tab="${name}"]`);
	const cluster = item.locator("..");
	if (!(await item.isVisible())) await cluster.locator("summary").click();
	await item.click();
}
