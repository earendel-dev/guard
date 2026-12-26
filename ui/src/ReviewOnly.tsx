import { useEffect, useState } from "react";
import { FullReport, type CaseReport } from "./FullReport";
import { SafetyNote } from "./SafetyNote";
import { languageNames, translate, type Language, type TranslationKey } from "./i18n";

export type Viewer = { Open(language: Language): Promise<CaseReport | null> };

export function ReviewOnly({ viewer }: { viewer: Viewer }) {
  const [lang, setLang] = useState<Language>("fa");
  const [report, setReport] = useState<CaseReport>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [shown, setShown] = useState(false);
  const t = (key: TranslationKey) => translate(lang, key);
  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
  }, [lang]);
  useEffect(() => {
    const hide = () => setShown(false);
    window.addEventListener("blur", hide);
    document.addEventListener("visibilitychange", hide);
    return () => {
      window.removeEventListener("blur", hide);
      document.removeEventListener("visibilitychange", hide);
    };
  }, []);
  async function open() {
    setBusy(true);
    setReport(undefined);
    setShown(false);
    setFailed(false);
    try { setReport((await viewer.Open(lang)) ?? undefined); }
    catch { setFailed(true); }
    finally { setBusy(false); }
  }
  return <main className="private-review">
    <section className="panel">
      <label>{t("language")} <select value={lang} onChange={e=>setLang(e.target.value as Language)}>
        {Object.entries(languageNames).map(([id,name])=><option key={id} value={id}>{name}</option>)}
      </select></label>
      <h1>{t("reviewOnly")}</h1>
      <p>{t("reviewLimits")}</p>
      <SafetyNote language={lang} checks={report?.checks}/>
      <button disabled={busy} onClick={open}>{t("savedCaseOpen")}</button>
      {failed && <p role="alert">{t("actionOpenCaseFailed")}</p>}
      {report && <button className="secondary" aria-expanded={shown} onClick={()=>setShown(!shown)}>{t(shown?"concealReview":"revealReview")}</button>}
    </section>
    {shown && report && <FullReport language={lang} report={report} busy={false} locked />}
  </main>;
}
