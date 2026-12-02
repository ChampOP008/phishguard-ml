import { useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2, Download, Link2, ShieldAlert } from 'lucide-react';
import { analyzePhishingUrl } from './utils/securityEngines';

const DEFAULT_BATCH = `https://github.com/ChampOP008
http://paypa1-secure-verify.xyz/login?id=8842
http://192.168.10.45/update-account/hdfc-kyc
https://docs.aws.amazon.com/wellarchitected/`;

export default function App() {
  const [mode, setMode] = useState('single');
  const [urlInput, setUrlInput] = useState('http://paypa1-secure-verify.xyz/login?id=8842');
  const [batchText, setBatchText] = useState(DEFAULT_BATCH);

  const singleAudit = useMemo(() => analyzePhishingUrl(urlInput), [urlInput]);
  const batchResults = useMemo(
    () =>
      batchText
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
        .map((u) => analyzePhishingUrl(u)),
    [batchText]
  );

  const exportResults = () => {
    const payload = mode === 'single' ? singleAudit : batchResults;
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'phishguard-ml-scan.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-[#080710] text-slate-100">
      <header className="sticky top-0 z-30 border-b border-white/10 bg-[#080710]/90 backdrop-blur-xl">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-violet-400/15 text-violet-400 ring-1 ring-violet-400/30">
              <Link2 className="h-5 w-5" />
            </span>
            <div>
              <h1 className="font-display text-lg font-bold tracking-tight text-white">
                PhishGuard ThreatAI
              </h1>
              <p className="font-mono text-[11px] text-violet-400">
                ML URL Feature Phishing Detector · by Abhay Naik
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex rounded-xl border border-white/10 bg-white/5 p-1">
              {['single', 'batch'].map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setMode(m)}
                  className={`rounded-lg px-3 py-1.5 font-mono text-xs font-semibold uppercase ${
                    mode === m ? 'bg-violet-400 text-slate-950' : 'text-slate-300'
                  }`}
                >
                  {m} Scan
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={exportResults}
              className="inline-flex items-center gap-1.5 rounded-xl border border-violet-400/30 bg-violet-400/10 px-3.5 py-2 font-mono text-xs font-semibold text-violet-300 hover:bg-violet-400/20"
            >
              <Download className="h-3.5 w-3.5" /> Export JSON
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6">
        {mode === 'single' ? (
          <>
            <div className="rounded-2xl border border-white/10 bg-[#100e1b] p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display text-lg font-bold text-white">Inspect Target URL</h2>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => setUrlInput('https://github.com/ChampOP008')}
                    className="rounded-lg border border-emerald-400/30 bg-emerald-400/10 px-2.5 py-1 font-mono text-[10px] text-emerald-300"
                  >
                    Safe Sample
                  </button>
                  <button
                    type="button"
                    onClick={() => setUrlInput('http://paypa1-secure-verify.xyz/login?id=8842')}
                    className="rounded-lg border border-rose-400/30 bg-rose-400/10 px-2.5 py-1 font-mono text-[10px] text-rose-300"
                  >
                    Phishing Sample
                  </button>
                </div>
              </div>
              <input
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                className="mt-4 w-full rounded-xl border border-white/15 bg-black/50 px-4 py-3 font-mono text-xs text-white outline-none focus:border-violet-400"
              />
            </div>

            {singleAudit.valid ? (
              <div className="grid gap-5 lg:grid-cols-12">
                <div className="flex flex-col items-center justify-center rounded-2xl border border-white/10 bg-[#100e1b] p-6 text-center lg:col-span-4">
                  <p className="font-mono text-[10px] text-slate-400 uppercase">ML Risk Score</p>
                  <p
                    className={`mt-2 font-display text-5xl font-bold ${
                      singleAudit.probability >= 55
                        ? 'text-rose-400'
                        : singleAudit.probability >= 25
                          ? 'text-amber-300'
                          : 'text-emerald-400'
                    }`}
                  >
                    {singleAudit.probability}%
                  </p>
                  <p className="mt-2 font-mono text-xs font-bold text-white">
                    {singleAudit.verdict}
                  </p>
                  <p className="mt-1 font-mono text-[11px] text-slate-400">
                    Host: {singleAudit.host}
                  </p>
                </div>

                <div className="grid gap-2.5 sm:grid-cols-2 lg:col-span-8">
                  {singleAudit.features.map((feat) => (
                    <div
                      key={feat.name}
                      className={`rounded-xl border p-3.5 ${
                        feat.triggered
                          ? 'border-rose-500/35 bg-rose-500/10'
                          : 'border-white/10 bg-[#100e1b]'
                      }`}
                    >
                      <div className="flex items-center justify-between font-mono text-xs">
                        <span className="font-bold text-white">{feat.name}</span>
                        <span className={feat.triggered ? 'text-rose-300' : 'text-emerald-400'}>
                          {feat.triggered ? `+${feat.weight} risk` : 'PASS'}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-400">{feat.detail}</p>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <p className="font-mono text-xs text-rose-400">{singleAudit.error}</p>
            )}
          </>
        ) : (
          <div className="grid gap-6 lg:grid-cols-12">
            <div className="rounded-2xl border border-white/10 bg-[#100e1b] p-5 lg:col-span-5">
              <h2 className="font-display text-base font-bold text-white">Batch URL List</h2>
              <textarea
                rows={10}
                value={batchText}
                onChange={(e) => setBatchText(e.target.value)}
                className="mt-3 w-full rounded-xl border border-white/10 bg-black/50 p-3 font-mono text-xs text-violet-300 outline-none focus:border-violet-400"
              />
            </div>
            <div className="space-y-2.5 rounded-2xl border border-white/10 bg-[#100e1b] p-5 lg:col-span-7">
              <h3 className="font-display text-base font-bold text-white">
                Batch Scan Results ({batchResults.length})
              </h3>
              {batchResults.map((res, idx) => (
                <div
                  key={idx}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/10 bg-black/40 p-3.5"
                >
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-mono text-xs text-white">
                      {res.valid ? res.url : res.error}
                    </p>
                  </div>
                  {res.valid && (
                    <span
                      className={`inline-flex items-center gap-1 rounded-full px-3 py-0.5 font-mono text-[11px] font-bold ${
                        res.probability >= 55
                          ? 'bg-rose-500/20 text-rose-300'
                          : res.probability >= 25
                            ? 'bg-amber-500/20 text-amber-300'
                            : 'bg-emerald-500/15 text-emerald-300'
                      }`}
                    >
                      {res.probability >= 55 ? (
                        <ShieldAlert className="h-3.5 w-3.5" />
                      ) : res.probability >= 25 ? (
                        <AlertTriangle className="h-3.5 w-3.5" />
                      ) : (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      )}
                      {res.probability}% · {res.verdict}
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
