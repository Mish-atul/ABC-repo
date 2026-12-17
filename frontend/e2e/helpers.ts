import { expect, type Page } from "@playwright/test";

export async function signIn(page: Page, username = "admin") {
  await page.goto("/");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill("e2e-only-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Exposure overview" })).toBeVisible();
}

export async function openWorkspace(page: Page, name: string) {
  await page.getByLabel("Workspace", { exact: true }).selectOption({ label: name });
  await expect(page.locator(".page").getByText(`${name}.`)).toBeVisible();
}
