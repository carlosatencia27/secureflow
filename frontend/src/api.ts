export type Sev = "critical" | "high" | "medium" | "low";
export const SEVERITIES: Sev[] = ["critical", "high", "medium", "low"];
export const SEV_LABEL: Record<Sev, string> = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja" };

export interface Run {
  id: number;
  repo: string;
  ref: string | null;
  commit: string | null;
  pull_request: number | null;
  run_url: string | null;
  created_at: string;
  decision: "blocked" | "passed";
  blocking: number;
  waived: number;
  info: number;
  ignored: number;
  source: string;
  by_severity: Record<Sev, number>;
}

export interface Finding {
  fingerprint: string;
  tool: string;
  category: string;
  rule_id: string;
  severity: Sev | "info";
  status: "blocking" | "waived" | "info" | "ignored";
  title: string;
  file: string;
  line: number;
  package: string | null;
  installed_version: string | null;
  fix: string | null;
  cve: string | null;
  is_new: boolean;
}

export interface RunDetail extends Run {
  findings: Finding[];
  fixed_since_previous: number | null;
  new_since_previous: number | null;
}

export interface TrendPoint extends Record<Sev, number> {
  id: number;
  created_at: string;
  decision: "blocked" | "passed";
  blocking: number;
}

export interface Summary {
  runs: number;
  blocked: number;
  block_rate: number;
  latest: Run | null;
  top_rules: { rule: string; count: number }[];
  by_tool: Record<string, number>;
}

async function get<T>(path: string, params: Record<string, string | undefined> = {}): Promise<T> {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v) q.set(k, v);
  const res = await fetch(`/api${path}${q.toString() ? `?${q}` : ""}`);
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json() as Promise<T>;
}

export const api = {
  repos: () => get<{ repo: string; runs: number; last_run: string }[]>("/repos"),
  runs: (repo?: string) => get<Run[]>("/runs", { repo, limit: "100" }),
  run: (id: number) => get<RunDetail>(`/runs/${id}`),
  trend: (repo?: string) => get<TrendPoint[]>("/trend", { repo, limit: "60" }),
  summary: (repo?: string) => get<Summary>("/summary", { repo }),
};

export const fmtDate = (iso: string) =>
  new Date(iso).toLocaleString("es-CO", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
