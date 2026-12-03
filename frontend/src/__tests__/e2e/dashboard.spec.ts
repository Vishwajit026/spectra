import { expect, test } from "@playwright/test";

test.describe("Spectra Dashboard E2E", () => {
  test("loads shell and navigates to Rule Workshop", async ({ page }) => {
    await page.goto("/");
    await expect(page.locator("header")).toBeVisible();
    await page.goto("/rules");
    await expect(page.getByText("Rules")).toBeVisible();
  });
});
