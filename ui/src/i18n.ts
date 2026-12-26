import en from "./locales/en.json";
import ru from "./locales/ru.json";
import zh from "./locales/zh.json";
import fa from "./locales/fa.json";
export type Language = "en" | "ru" | "zh" | "fa";
export type TranslationKey = keyof typeof en;
const resources: Record<Language, Partial<Record<TranslationKey, string>>> = {
  en,
  ru,
  zh,
  fa,
};
/** Translate interface labels with an explicit English fallback. */
export function translate(language: Language, key: TranslationKey): string {
  return resources[language]?.[key] || en[key];
}
export const languageNames = {
  en: en.nativeName,
  ru: ru.nativeName,
  zh: zh.nativeName,
  fa: fa.nativeName,
};
