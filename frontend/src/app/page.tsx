"use client";

import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Bug, CheckCircle2, Download, FileText, RefreshCw, ShieldCheck, XCircle } from "lucide-react";
import { apiFetch } from "@/lib/api";

interface LogEvent {
  id: number;
  timestamp: string;
  source_ip: string;
  method: string;
  path: string;
  status_code: number;
  event_type: string;
  is_synthetic: boolean;
}

interface BugTestCase {
  id: string;
  category: string;
  name: string;
  status: "pass" | "fail" | "warn";
  severity: "critical" | "high" | "medium" | "low" | "info";
  details: string;
}

interface BugScanResult {
  url: string;
  final_url: string;
  target_ip: string;
  server: string;
  status_code: number;
  page_size_kb: number;
  redirect_count: number;
  elapsed_ms: number;
  summary: {
    total: number;
    passed: number;
    failed: number;
    warned: number;
    score: number;
  };
  tests: BugTestCase[];
}

export default function DashboardPage() {
  const [logs, setLogs] = useState<LogEvent[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const [scanUrlInput, setScanUrlInput] = useState("");
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<BugScanResult | null>(null);
  const [filter, setFilter] = useState<"all" | "fail" | "warn" | "pass">("all");

  const fetchLogs = useCallback(async () => {
    setRefreshing(true);
    try {
      const data = await apiFetch<LogEvent[]>("/logs?limit=25");
      setLogs(data);
    } catch {
      // ignore transient fetch errors
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    fetchLogs();
  }, [fetchLogs]);

  async function handleScanBugs(e: React.FormEvent) {
    e.preventDefault();
    if (!scanUrlInput.trim()) return;
    setScanning(true);
    setScanError(null);
    try {
      const data = await apiFetch<BugScanResult>("/logs/scan-bugs", {
        method: "POST",
        body: JSON.stringify({ url: scanUrlInput.trim() }),
      });
      setScanResult(data);
      await fetchLogs();
    } catch (err) {
      setScanError(err instanceof Error ? err.message : "Failed to scan URL");
      setScanResult(null);
    } finally {
      setScanning(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/70 px-6 py-4">
        <div className="mx-auto flex max-w-7xl items-center justify-between">
          <div className="flex items-center gap-3">
            <ShieldCheck className="h-7 w-7 text-cyan-400" />
            <span className="text-lg font-bold tracking-tight">BugRakshak</span>
            <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-medium text-cyan-300">
              Open QA &amp; Security Suite
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 p-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center gap-2">
            <Bug className="h-5 w-5 text-cyan-400" />
            <h2 className="text-base font-semibold text-slate-100">Website Bug &amp; Test Case Scanner</h2>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Paste any project or website URL to run automated availability, security, performance, HTML/SEO, and exposure test cases:
          </p>
          <form onSubmit={handleScanBugs} className="mt-4 flex gap-2">
            <input
              type="url"
              required
              value={scanUrlInput}
              onChange={(e) => setScanUrlInput(e.target.value)}
              placeholder="https://example.com"
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={scanning}
              className="rounded-lg bg-cyan-600 px-5 py-2 text-xs font-medium text-white transition hover:bg-cyan-500 disabled:opacity-50"
            >
              {scanning ? "Running Tests..." : "Run Bug & Test Suite"}
            </button>
          </form>

          {scanError && (
            <p className="mt-3 rounded-lg border border-red-900/60 bg-red-950/40 px-3 py-2 text-xs text-red-300">
              {scanError}
            </p>
          )}

          {scanResult && (
            <div className="mt-5 space-y-4">
              <div className="grid gap-3 sm:grid-cols-5">
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                  <span className="text-xs text-slate-400">Health Score</span>
                  <p className="mt-1 text-xl font-bold text-cyan-400">{scanResult.summary.score}%</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                  <span className="text-xs text-slate-400">Total Tests</span>
                  <p className="mt-1 text-xl font-bold text-slate-100">{scanResult.summary.total}</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                  <span className="text-xs text-slate-400">Passed</span>
                  <p className="mt-1 text-xl font-bold text-emerald-400">{scanResult.summary.passed}</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                  <span className="text-xs text-slate-400">Bugs Found</span>
                  <p className="mt-1 text-xl font-bold text-red-400">{scanResult.summary.failed}</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                  <span className="text-xs text-slate-400">Warnings</span>
                  <p className="mt-1 text-xl font-bold text-amber-400">{scanResult.summary.warned}</p>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
                  <span>
                    Target: <span className="font-mono text-slate-200">{scanResult.final_url}</span>
                  </span>
                  <span>
                    IP: <span className="font-mono text-cyan-300">{scanResult.target_ip}</span>
                  </span>
                  <span>
                    Server: <span className="font-mono text-slate-200">{scanResult.server}</span>
                  </span>
                  <span>
                    {scanResult.elapsed_ms} ms · {scanResult.page_size_kb} KB · HTTP {scanResult.status_code}
                  </span>
                </div>
                <div className="flex flex-wrap gap-1.5 text-xs">
                  {(["all", "fail", "warn", "pass"] as const).map((f) => (
                    <button
                      key={f}
                      onClick={() => setFilter(f)}
                      className={`rounded-md px-2.5 py-1 capitalize ${
                        filter === f
                          ? "bg-cyan-600 text-white"
                          : "border border-slate-700 bg-slate-800 text-slate-300 hover:bg-slate-700"
                      }`}
                    >
                      {f === "fail" ? "Bugs Found" : f === "warn" ? "Warnings" : f}
                    </button>
                  ))}
                  <button
                    onClick={() => {
                      const blob = new Blob([JSON.stringify(scanResult, null, 2)], { type: "application/json" });
                      const a = document.createElement("a");
                      a.href = URL.createObjectURL(blob);
                      a.download = `bugrakshak-report-${scanResult.target_ip}.json`;
                      a.click();
                    }}
                    className="flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-600/20 px-3 py-1 font-medium text-emerald-300 shadow-sm shadow-emerald-950/50 transition hover:border-emerald-400/60 hover:bg-emerald-600/30"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export JSON
                  </button>
                  <button
                    onClick={() => {
                      const win = window.open("", "_blank");
                      if (!win) return;
                      const rows = scanResult.tests
                        .map(
                          (t) =>
                            `<tr><td>${t.id}</td><td>${t.category}</td><td>${t.name}</td><td style="font-weight:600;color:${
                              t.status === "pass" ? "#059669" : t.status === "warn" ? "#d97706" : "#dc2626"
                            }">${t.status.toUpperCase()}</td><td>${t.severity.toUpperCase()}</td><td>${t.details}</td></tr>`
                        )
                        .join("");
                      win.document.write(`<!doctype html><html><head><title>BugRakshak Report - ${scanResult.final_url}</title><style>body{font-family:system-ui,sans-serif;padding:24px;color:#0f172a}h1{margin:0 0 6px}p{margin:4px 0;color:#475569;font-size:13px}table{width:100%;border-collapse:collapse;margin-top:16px;font-size:12px}th,td{border:1px solid #cbd5e1;padding:8px;text-align:left}th{background:#f1f5f9}</style></head><body><h1>BugRakshak QA &amp; Security Report</h1><p><strong>Target:</strong> ${scanResult.final_url} &nbsp;|&nbsp; <strong>IP:</strong> ${scanResult.target_ip} &nbsp;|&nbsp; <strong>Server:</strong> ${scanResult.server}</p><p><strong>Score:</strong> ${scanResult.summary.score}% &nbsp;|&nbsp; <strong>Total:</strong> ${scanResult.summary.total} &nbsp;|&nbsp; <strong>Passed:</strong> ${scanResult.summary.passed} &nbsp;|&nbsp; <strong>Bugs:</strong> ${scanResult.summary.failed} &nbsp;|&nbsp; <strong>Warnings:</strong> ${scanResult.summary.warned}</p><table><thead><tr><th>ID</th><th>Category</th><th>Test Case</th><th>Status</th><th>Severity</th><th>Details</th></tr></thead><tbody>${rows}</tbody></table></body></html>`);
                      win.document.close();
                      win.focus();
                      win.print();
                    }}
                    className="flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-600/20 px-3 py-1 font-medium text-cyan-300 shadow-sm shadow-cyan-950/50 transition hover:border-cyan-400/60 hover:bg-cyan-600/30"
                  >
                    <FileText className="h-3.5 w-3.5" />
                    Export PDF
                  </button>
                </div>
              </div>

              <div className="divide-y divide-slate-800/70 rounded-lg border border-slate-800 bg-slate-950">
                {scanResult.tests
                  .filter((t) => filter === "all" || t.status === filter)
                  .map((t) => (
                    <div key={t.id} className="flex items-start justify-between gap-4 p-3 text-xs">
                      <div className="flex items-start gap-2.5">
                        {t.status === "pass" && <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />}
                        {t.status === "fail" && <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />}
                        {t.status === "warn" && <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />}
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-slate-400">{t.id}</span>
                            <span className="font-semibold text-slate-200">{t.name}</span>
                            <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">
                              {t.category}
                            </span>
                          </div>
                          <p className="mt-0.5 text-slate-400">{t.details}</p>
                        </div>
                      </div>
                      <span
                        className={`shrink-0 rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                          t.severity === "critical" || t.severity === "high"
                            ? "bg-red-950 text-red-300"
                            : t.severity === "medium"
                              ? "bg-amber-950 text-amber-300"
                              : "bg-slate-800 text-slate-400"
                        }`}
                      >
                        {t.severity}
                      </span>
                    </div>
                  ))}
              </div>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Ingested Logs ({logs.length})</h2>
            <button
              onClick={fetchLogs}
              disabled={refreshing}
              className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
              {refreshing ? "Refreshing..." : "Refresh"}
            </button>
          </div>
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="pb-2 pr-4">Time</th>
                  <th className="pb-2 pr-4">Source IP</th>
                  <th className="pb-2 pr-4">Method</th>
                  <th className="pb-2 pr-4">Path</th>
                  <th className="pb-2 pr-4">Status</th>
                  <th className="pb-2 pr-4">Event Type</th>
                  <th className="pb-2">Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300">
                {logs.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-6 text-center text-slate-500">
                      No logs yet. Run the simulator or paste the tracker script into any website.
                    </td>
                  </tr>
                ) : (
                  logs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-800/30">
                      <td className="py-2 pr-4 text-slate-400">
                        {new Date(log.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="py-2 pr-4 font-mono">{log.source_ip}</td>
                      <td className="py-2 pr-4 font-mono text-cyan-300">{log.method}</td>
                      <td className="py-2 pr-4 font-mono">{log.path}</td>
                      <td className="py-2 pr-4">{log.status_code}</td>
                      <td className="py-2 pr-4">
                        <span className="rounded bg-slate-800 px-2 py-0.5 text-xs">{log.event_type}</span>
                      </td>
                      <td className="py-2 text-slate-400">{log.is_synthetic ? "Simulator" : "Live"}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </main>
    </div>
  );
}
