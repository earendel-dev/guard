import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("AndroidQF progress and cancellation stay next to the active import", async ({ page }) => {
  await page.addInitScript(() => {
    let running = false;
    let stop: (() => void) | undefined;
    (window as any).go = { main: { Desktop: {
      Status: async () => ({
        running, progress: running ? "SAVING_ANDROIDQF_ZIP" : "IDLE",
        saved_bytes_done: 2 ** 30, saved_bytes_total: 5 * 2 ** 30,
      }),
      ImportAndroidQF: async () => {
        running = true;
        await new Promise<void>((resolve) => { stop = resolve; });
        return "";
      },
      Cancel: async () => { running = false; stop?.(); },
    } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Evidence vault", exact: false }).click();
  await page.getByLabel("I have authorization from the original device owner").check();
  const panel = page.locator("section").filter({
    has: page.getByRole("heading", { name: "Import saved AndroidQF capture", exact: true }),
  });
  await panel.getByRole("button", { name: "Import AndroidQF ZIP" }).click();
  await expect(panel.getByRole("status")).toHaveText("Saving the original ZIP… 1 of 5 GiB");
  await panel.getByRole("button", { name: "Stop safely" }).click();
  await expect(panel.getByRole("status")).toHaveCount(0);
});

for (const outcome of ["directory", "zip", "cancel", "failure"]) {
  test(`AndroidQF import ${outcome} requires separate authorization and preserves case scope`, async ({page}) => {
    await page.addInitScript((outcome)=>{
      let done=false;
      (window as any).importCalls=[];
      (window as any).go={main:{Desktop:{
        Status:async()=>({running:false,progress:done?"FINISHED":"IDLE",case_path:done?"imported-fixture":"",report:done?{
          case_id:"imported-fixture",device:{source:"saved capture"},host:{trust:"UNKNOWN"},
          checks:[{id:"androidqf-import",status:outcome==="failure"?"FAILED":"COMPLETED",tool:"guard-import",reason:"All available source records preserved"},
            {id:"mvt",status:"PARTIAL",tool:"mvt",reason:"Incomplete original acquisition"}],
          findings:[],conclusion:"INCONCLUSIVE",high_risk:false,limitations:[]}:null}),
        ImportAndroidQF:async(...args:any[])=>{
          (window as any).importCalls.push(args);
          if (args[1]!==true) throw Error("Consent missing");
          await new Promise<void>((resolve) => {
            (window as any).finishImport = resolve;
          });
          if (outcome==="cancel") return "";
          done=true;
          if (outcome==="failure") throw Error("Unsafe source rejected; preserved failed case");
          return "imported-fixture";
        },
        Devices:async()=>{throw Error("No device may be contacted for import");},
        Export:async()=>"complete-fixture.zip",
      }}};
    },outcome);
    await page.goto("/");
    await page.getByRole("button",{name:"Evidence vault",exact:false}).click();
    const button=page.getByRole("button",{name:outcome==="zip"?"Import AndroidQF ZIP":"Import saved AndroidQF capture",exact:true});
    await expect(button).toBeDisabled();
    await page.getByLabel("I have authorization from the original device owner").check();
    await button.click();
    await expect(button).toBeDisabled();
    await page.evaluate(() => (window as any).finishImport());
    await expect(button).toBeEnabled();
    expect(await page.evaluate(()=>(window as any).importCalls)).toEqual([["en",true,outcome==="zip"]]);
    const exportButton=page.getByRole("button",{name:"Export complete encrypted case"});
    if (outcome==="cancel") await expect(exportButton).toBeDisabled();
    else {
      await expect(exportButton).toBeEnabled();
      if (outcome==="failure") await expect(page.getByText("Error: Unsafe source rejected; preserved failed case")).toBeVisible();
      await page.getByRole("button",{name:"Coverage & engines"}).click();
      await expect(page.getByRole("cell",{name:"Partial coverage",exact:true})).toBeVisible();
    }
  });
}

for (const outcome of ["success", "cancel", "error", "stop"]) {
  test(`saved case replay ${outcome} never requests a device`, async ({ page }) => {
    await page.addInitScript((outcome) => {
      let completed = false;
      let running = false;
      let stop: (()=>void) | undefined;
      (window as any).replayCalls = [];
      (window as any).go = { main: { Desktop: {
        Status: async () => ({ running, progress: completed ? "FINISHED" : "IDLE",
          report: completed ? { case_id: "derived-fixture", device: {}, host: {trust:"UNKNOWN"},
            checks: [{id:"clamav",status:"PARTIAL",reason:"Historical data unavailable",tool:"clamav"}],
            findings: [], conclusion: "INCONCLUSIVE",high_risk:false,limitations:[] } : null }),
        Devices: async () => { throw Error("Device access forbidden in offline test"); },
        ReplayCase: async (...args: string[]) => {
          (window as any).replayCalls.push(args);
          running = true;
          if (outcome === "stop") await new Promise<void>(resolve => { stop = resolve; });
          else await new Promise(resolve => setTimeout(resolve, 300));
          running = false;
          if (outcome === "error") throw Error("Synthetic owner key mismatch");
          if (outcome === "cancel") return "";
          completed = true; return "fixture-derived";
        },
        Export: async () => "fixture.zip",
        Cancel: async () => { (window as any).cancelCalled = true; running = false; stop?.(); },
      } } };
    }, outcome);
    await page.goto("/");
    await page.getByRole("button", {name:"Evidence vault",exact:false}).click();
    const replay = page.getByRole("button",{name:"Reanalyze saved case",exact:true});
    await replay.click();
    await expect(page.getByRole("button",{name:"Reanalyzing saved evidence…"})).toBeDisabled();
    if (outcome === "stop") {
      await page.getByRole("button",{name:"Stop safely"}).click();
      expect(await page.evaluate(()=>(window as any).cancelCalled)).toBe(true);
    }
    await expect(replay).toBeEnabled();
    expect(await page.evaluate(() => (window as any).replayCalls)).toEqual([["en"]]);
    const exportButton = page.getByRole("button",{name:"Export complete encrypted case"});
    if (outcome === "success" || outcome === "stop") {
      await expect(exportButton).toBeEnabled();
      await expect(page.getByText("Offline reanalysis completed; review coverage before interpreting findings.")).toBeVisible();
      await page.getByRole("button",{name:"Coverage & engines"}).click();
      await expect(page.getByRole("cell",{name:"Partial coverage",exact:true})).toBeVisible();
    } else {
      await expect(exportButton).toBeDisabled();
      if (outcome === "error") await expect(page.getByText("Error: Synthetic owner key mismatch")).toBeVisible();
      else await expect(page.getByText("Offline reanalysis completed; review coverage before interpreting findings.")).toHaveCount(0);
    }
  });
}

test("language, themes, safety advisory and keyboard-visible controls", async ({
  page,
}) => {
  await page.goto("/");
  await expect(
    page.getByRole("heading", { name: "Phone check", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Check phone", exact: true }),
  ).toBeDisabled();
  await page.getByLabel("I suspect targeted surveillance").check();
  await expect(page.getByRole("alert")).toContainText(
    "Critical safety advisory",
  );
  const audit = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa"])
    .analyze();
  expect(audit.violations).toEqual([]);
  await page.screenshot({ path: "../work/ui-overview.png", fullPage: true });
  await page.getByRole("button", { name: "Settings", exact: false }).click();
  await page.getByRole("button", { name: "Black", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "black");
  await page.getByLabel("Language", { exact: true }).selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await page.screenshot({
    path: "../work/ui-persian-dark.png",
    fullPage: true,
  });
  await page.getByRole("combobox").first().selectOption("ru");
  await expect(page.locator("html")).toHaveAttribute("lang", "ru");
});

test("real workflow UI uses safe backend methods and retains incomplete coverage", async ({
  page,
}) => {
  await page.addInitScript(() => {
    let running = false;
    let done = false;
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => ({
            running,
            progress: done ? "FINISHED" : "IDLE",
            report: done
              ? {
                  case_id: "synthetic",
                    device: { model: "Synthetic", serial: "FIXTURE" },
                  host: { trust: "UNKNOWN" },
                  checks: [
                    {
                      id: "mvt",
                      status: "NOT_AVAILABLE",
                      reason: "not installed",
                      tool: "mvt",
                    },
                  ],
                  findings: [],
                  conclusion: "INCONCLUSIVE",
                  high_risk: false,
                  limitations: [],
                }
              : null,
          }),
          Devices: async () => [
            {
              serial: "FIXTURE",
              state: "device",
              description: "model:Synthetic",
            },
          ],
          Start: async (serial: string, consent: boolean) => {
            if (serial !== "FIXTURE" || !consent) throw Error("unsafe request");
            running = true;
            setTimeout(() => {
              running = false;
              done = true;
            }, 200);
          },
          Cancel: async () => {
            running = false;
          },
          Host: async () => ({ trust: "UNKNOWN" }),
          Export: async () => "",
        },
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Check phone", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("FIXTURE");
  await dialog.getByLabel("I authorize read-only ADB").check();
  await dialog.getByRole("button", { name: "Start check", exact: true }).click();
  await expect(page.locator("code").filter({ hasText: /^INCONCLUSIVE$/ })).toBeVisible();
  await page.getByRole("button", { name: "Coverage & engines" }).click();
  await expect(page.getByRole("cell", { name: "Not available" })).toBeVisible();
});
