import { test, expect } from "@playwright/test";
import fa from "../src/locales/fa.json" with { type: "json" };
for (const status of ["PARTIAL","COMPLETED","FAILED","NOT_AVAILABLE"]) {
  test("Persian restricted viewer "+status, async ({page})=>{
    await page.setViewportSize({ width:960, height:680 });
    await page.addInitScript(status=>{
      const sample = {case_id:"fixture",device:{model:"PRIVATE_FIXTURE"},host:{},conclusion:"INCONCLUSIVE",checks:[{id:"ios-profile-traces",tool:"fixture",status,reason:"fixture"}],findings:[],limitations:[]};
      Object.assign(window,{go:{main:{ReportViewer:{Open:async()=>sample}}}});
    },status);
    await page.goto("/");
    await expect(page.locator("html")).toHaveAttribute("dir","rtl");
    await expect(page.getByText(fa.safetyBeforeUse)).toBeVisible();
    await page.getByRole("button",{name:fa.savedCaseOpen}).click();
    await expect(page.getByText("PRIVATE_FIXTURE")).toHaveCount(0);
    await page.getByRole("button",{name:fa.revealReview}).click();
    await expect(page.getByText("PRIVATE_FIXTURE")).toBeVisible();
    await expect(page.getByText(fa.iosProfileTraces)).toBeVisible();
    await expect(page.getByRole("button",{name:fa.export})).toHaveCount(0);
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBe(true);
    await page.evaluate(()=>window.dispatchEvent(new Event("blur")));
    await expect(page.getByText("PRIVATE_FIXTURE")).toHaveCount(0);
  });
}
