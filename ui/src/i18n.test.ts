import { describe, it, expect } from "vitest";
import { translate, type Language, type TranslationKey } from "./i18n";
import en from "./locales/en.json";
import ru from "./locales/ru.json";
import zh from "./locales/zh.json";
import fa from "./locales/fa.json";
describe("localization coverage", () => {
  it("falls back safely for an invalid persisted language", () => {
    expect(translate("invalid" as Language, "title")).toBe(en.title);
  });
  it("has a nonempty translation for every interface key", () => {
    for (const resource of [ru, zh, fa]) {
      expect(Object.keys(resource).sort()).toEqual(Object.keys(en).sort());
    }
    for (const lang of ["en", "ru", "zh", "fa"] as Language[]) {
      for (const key of Object.keys(en) as TranslationKey[]) {
        expect(translate(lang, key).length).toBeGreaterThan(0);
      }
    }
  });
  it("retains the critical safety advisory in every language", () => {
    for (const lang of ["en", "ru", "zh", "fa"] as Language[]) {
      expect(translate(lang, "safety").length).toBeGreaterThan(100);
    }
  });
});
