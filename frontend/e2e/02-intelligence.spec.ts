import { expect, type Page, test } from "@playwright/test";
import { openWorkspace, signIn } from "./helpers";

test.describe.configure({ mode: "serial" });
const failures: string[] = [];
test.beforeEach(async ({ page }) => {
  page.on("pageerror", (error) => failures.push(String(error)));
  page.on("console", (m) => m.type() === "error" && !m.text().includes("Failed to load resource") && failures.push(m.text()));
});
test.afterEach(() => expect(failures.splice(0)).toEqual([]));

const row = (page: Page, text: string | RegExp) => page.getByRole("row").filter({ hasText: text });
async function demo(page: Page, user = "admin") {
  await signIn(page, user);
  await openWorkspace(page, "Synthetic Demo");
  await expect(page.getByText("SIMULATED DATA", { exact: true })).toBeVisible();
}

test("overview totals match the risk queue", async ({ page }) => {
  await demo(page);
  for (const band of ["Critical", "High"]) {
    const link = page.getByRole("link", { name: new RegExp(`^${band} \\d+$`) });
    const count = (await link.innerText()).match(/\d+/)![0];
    await link.click();
    await expect(page.locator(".pager")).toContainText(`of ${count}`);
    await page.goBack();
  }
});

test("a finding explains itself and records the review", async ({ page }) => {
  await demo(page);
  await page.getByRole("link", { name: "Findings", exact: true }).click();
  await page.getByLabel("Search CVE, product or asset").fill("CVE-2019-11043");
  await page.getByRole("link", { name: "CVE-2019-11043" }).click();
  await expect(page.getByText("PHP 7.3.9 is within the affected range").first()).toBeVisible();
  await expect(page.getByText("Not tested", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: /Risk estimate: \d/ })).toBeVisible();
  await page.getByRole("button", { name: "Draft a remark" }).click();
  await expect(page.getByText("Needs analyst review")).toBeVisible();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByLabel("Next step").fill("Ask the platform team to confirm the PHP version.");
  await page.getByRole("button", { name: "Approve edited text" }).click();
  await expect(page.getByText("Approved by admin")).toBeVisible();
  await page.getByRole("button", { name: "Update finding" }).click();
  await page.getByLabel("New value").selectOption("confirmed");
  await page.getByLabel("Reason").fill("The owner confirmed the version");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.getByText("Review status: New to Confirmed")).toBeVisible();
});

test("a backported fix is ruled out with its reason", async ({ page }) => {
  await demo(page);
  await page.goto("/findings?state=closed");
  await page.getByRole("link", { name: "CVE-2021-23017" }).click();
  await expect(page.getByText("already contains the fix (1.18.0-6.1)").first()).toBeVisible();
  await expect(page.getByText("Does not apply", { exact: true }).first()).toBeVisible();
});

test("bulk change, saved view and column chooser", async ({ page }) => {
  await demo(page);
  await page.goto("/findings?applicability=needs_verification");
  const boxes = page.getByRole("checkbox", { name: "Select this row" });
  await boxes.first().waitFor();
  const total = await boxes.count();
  await page.getByRole("checkbox", { name: "Select every row on this page" }).check();
  await expect(page.getByText(`${total} selected`)).toBeVisible();
  await page.getByRole("button", { name: "Change status" }).click();
  await page.getByLabel("New value").selectOption("needs_validation");
  await page.getByLabel("Reason").fill("Ask the owners for package lists");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(row(page, "Needs validation")).toHaveCount(total);

  await page.getByRole("button", { name: "Views and columns" }).click();
  await page.getByRole("checkbox", { name: "EPSS" }).uncheck();
  await page.getByLabel("Save the current filters").fill("To verify");
  await page.getByRole("button", { name: "Save view" }).click();
  await expect(page.getByRole("button", { name: "To verify", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("columnheader", { name: "EPSS" })).toHaveCount(0);
  await page.goto("/findings");
  await page.getByRole("button", { name: "Views and columns" }).click();
  await page.getByRole("button", { name: "To verify", exact: true }).click();
  await expect(page).toHaveURL(/applicability=needs_verification/);
  await expect(page.getByRole("columnheader", { name: "EPSS" })).toHaveCount(0);
});

test("third parties and threat matches can be reviewed", async ({ page }) => {
  await demo(page);
  await page.getByRole("link", { name: "Third parties" }).click();
  await row(page, "PaySetu").getByRole("button", { name: "Review" }).click();
  await page.getByLabel("Reason").fill("Contract register checked");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(row(page, "PaySetu")).toContainText("Confirmed");
  await page.getByRole("link", { name: "Threat intelligence" }).click();
  await expect(row(page, "meridlanbank[.]example")).toContainText("is one edit away from 'meridianbank'");
  await row(page, "meridlanbank[.]example").getByRole("button", { name: "Confirm" }).click();
  await page.getByLabel("Reason").fill("Looks like our login page");
  await page.getByRole("button", { name: "Confirm match" }).click();
  await expect(row(page, "meridlanbank[.]example")).toContainText("Confirmed: Looks like our login page");
});

test("graph, choke point, simulation and fix", async ({ page }) => {
  await demo(page);
  await page.getByRole("link", { name: "Attack surface graph" }).click();
  await expect(page.locator(".graph-canvas canvas").first()).toBeVisible();
  const drawn = page.locator(".graph-tools [role=status]");
  const before = await drawn.innerText();
  await expect(page.getByText("Has open findings")).toBeVisible();
  await page.getByRole("checkbox", { name: "Technology" }).check();
  await expect(drawn).not.toHaveText(before);
  await page.getByLabel("Find by name").fill("pay.meridian");
  await page.getByRole("button", { name: "https://pay.meridianbank.example" }).first().click();
  await expect(page.getByRole("heading", { name: "Selected item" })).toBeVisible();
  await page.getByLabel("Find by name").fill("");
  await page.getByLabel("Highlight a path").selectOption({ index: 1 });

  await page.getByRole("link", { name: "ChokePoint analysis" }).click();
  await expect(page.getByRole("row").nth(1)).toContainText("api.meridianbank.example");
  await page.getByRole("row").nth(1).getByRole("button", { name: "What if?" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("SIMULATION ONLY")).toBeVisible();
  await dialog.getByLabel("Name").fill("Patch the API gateway");
  await dialog.getByRole("button", { name: "Run simulation" }).click();
  const cells = dialog.getByRole("row", { name: /Modelled paths/ }).getByRole("cell");
  const [from, to] = [Number(await cells.nth(1).innerText()), Number(await cells.nth(2).innerText())];
  expect(to).toBeLessThan(from);
  await dialog.getByRole("button", { name: "Done" }).click();
  await row(page, "Patch the API gateway").getByRole("link", { name: "Propose as a fix" }).click();
  await page.getByLabel("Finding", { exact: true }).selectOption({ index: 1 });
  await page.getByLabel("What should be done").fill("Upgrade to a fixed release");
  await page.getByRole("button", { name: "Propose fix" }).click();
  await expect(page.getByText(`${from} to ${to} paths`)).toBeVisible();
  for (const step of ["Approved", "Implemented"]) {
    await page.getByRole("button", { name: step, exact: true }).click();
    await page.getByLabel("Reason").fill("Agreed in review");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.getByRole("dialog")).toBeHidden();
  }
  await expect(page.getByRole("button", { name: "Verified", exact: true })).toBeDisabled();
});

test("a schedule runs by itself in the lab", async ({ page }) => {
  await signIn(page);
  await openWorkspace(page, "Local Lab");
  await page.getByRole("link", { name: "Monitoring" }).click();
  await page.getByRole("button", { name: "New schedule" }).click();
  await page.getByLabel("Scope", { exact: true }).selectOption({ label: "Juice Shop on this machine" });
  await page.getByRole("button", { name: "Create schedule" }).click();
  await expect(row(page, "Every 48 h")).toContainText("Enabled");
  await page.getByRole("button", { name: "Run now" }).click();
  await page.getByLabel("Reason").fill("First run");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(row(page, "Every 48 h")).toContainText("Completed", { timeout: 40_000 });
  await page.getByRole("link", { name: "Completed" }).click();
  await expect(page.getByText("scheduler", { exact: true }).first()).toBeVisible();
});

test("services, reports and sources", async ({ page }) => {
  await demo(page);
  await page.getByRole("link", { name: "Business services" }).click();
  await page.getByRole("button", { name: "New service" }).click();
  await page.getByLabel("Name").fill("Recruitment");
  await page.getByRole("button", { name: "Create service" }).click();
  await expect(page.getByRole("heading", { name: "Recruitment" })).toBeVisible();
  await page.getByRole("link", { name: "Reports" }).click();
  await page.getByRole("link", { name: "Executive summary" }).click();
  await expect(page.getByText("SIMULATED DATA. This organisation and its findings are invented.")).toBeVisible();
  await expect(page.getByText("No exploit was attempted")).toBeVisible();
  await page.emulateMedia({ media: "print" });
  await expect(page.getByRole("navigation", { name: "Main" })).toBeHidden();
  await page.emulateMedia({ media: "screen" });
  await page.getByRole("link", { name: "Intelligence sources" }).click();
  await expect(row(page, "NVD vulnerability records")).toContainText("12");
});

test("an executive can read but not change intelligence", async ({ page }) => {
  await demo(page, "exec");
  await page.goto("/findings");
  await expect(page.getByRole("checkbox")).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Reports" })).toHaveCount(0);
  await page.goto("/choke-points");
  await expect(page.getByRole("button", { name: /what/i })).toHaveCount(0);
});
