import { useCallback, useEffect, useState } from "react";
import { SEVERITIES, SEV_LABEL, api, fmtDate, type Run, type RunDetail, type Summary, type TrendPoint } from "./api";
import { TrendChart } from "./TrendChart";

const STATUS_LABEL = { blocking: "⛔ Bloquea", waived: "⚠️ Excepción", info: "ℹ️ Informativo", ignored: "Ignorado" };

export default function App() {
  const [repos, setRepos] = useState<string[]>([]);
  const [repo, setRepo] = useState<string>("");
  const [summary, setSummary] = useState<Summary | null>(null);
  const [trend, setTrend] = useState<TrendPoint[]>([]);
  const [runs, setRuns] = useState<Run[]>([]);
  const [detail, setDetail] = useState<RunDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [onlyBlocking, setOnlyBlocking] = useState(false);

  const load = useCallback(async () => {
    try {
      const r = repo || undefined;
      const [rs, s, t, list] = await Promise.all([api.repos(), api.summary(r), api.trend(r), api.runs(r)]);
      setRepos(rs.map((x) => x.repo));
      setSummary(s);
      setTrend(t);
      setRuns(list);
      setError(null);
    } catch (e) {
      setError(`No se pudo leer la API (${(e as Error).message}). ¿Está corriendo docker compose?`);
    }
  }, [repo]);

  useEffect(() => {
    void load();
  }, [load]);

  const open = async (id: number) => {
    try {
      setDetail(await api.run(id));
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const latest = summary?.latest;
  const findings = (detail?.findings ?? []).filter((f) => !onlyBlocking || f.status === "blocking");

  return (
    <div className="page">
      <header className="top">
        <div>
          <h1>SecureFlow</h1>
          <p className="muted">Semgrep · Gitleaks · Trivy → una decisión por Pull Request</p>
        </div>
        <div className="filters">
          <label>
            Repositorio{" "}
            <select value={repo} onChange={(e) => setRepo(e.target.value)}>
              <option value="">Todos</option>
              {repos.map((r) => (
                <option key={r} value={r}>{r}</option>
              ))}
            </select>
          </label>
          <button onClick={() => void load()}>Actualizar</button>
        </div>
      </header>

      {error && <div className="alert" role="alert">{error}</div>}
      {runs.some((r) => r.source === "demo") && (
        <div className="note">
          Incluye <strong>datos sintéticos de demostración</strong> (empresa ficticia Acme Andina), generados a partir
          de escaneos reales de <code>demo/vulnerable-app</code> y <code>demo/fixed-app</code>.
        </div>
      )}

      <section className="tiles">
        <Tile label="Ejecuciones" value={summary?.runs ?? 0} />
        <Tile label="Bloqueadas" value={summary ? `${Math.round(summary.block_rate * 100)} %` : "–"}
          sub={summary ? `${summary.blocked} de ${summary.runs}` : ""} />
        <Tile label="Última decisión"
          value={latest ? (latest.decision === "blocked" ? "⛔ Bloqueado" : "✅ Aprobado") : "–"}
          sub={latest ? `${latest.repo} · ${fmtDate(latest.created_at)}` : ""} />
        <Tile label="Críticas + altas abiertas" value={latest ? latest.by_severity.critical + latest.by_severity.high : "–"}
          sub="en la última ejecución" />
      </section>

      <section className="card">
        <h2>Tendencia de hallazgos abiertos</h2>
        <TrendChart points={trend} onSelect={(id) => void open(id)} />
      </section>

      <div className="cols">
        <section className="card">
          <h2>Ejecuciones</h2>
          <div className="tbl-scroll"><table className="tbl clickable">
            <thead>
              <tr>
                <th>Fecha</th><th>Repo</th><th>PR</th><th>Decisión</th><th className="num">Bloquean</th>
                {SEVERITIES.map((s) => <th key={s} className="num">{SEV_LABEL[s]}</th>)}
              </tr>
            </thead>
            <tbody>
              {runs.map((r) => (
                <tr key={r.id} onClick={() => void open(r.id)} className={detail?.id === r.id ? "sel" : ""}>
                  <td>{fmtDate(r.created_at)}</td>
                  <td>{r.repo}</td>
                  <td>{r.pull_request ? `#${r.pull_request}` : "–"}</td>
                  <td>{r.decision === "blocked" ? "⛔ Bloqueado" : "✅ Aprobado"}</td>
                  <td className="num">{r.blocking}</td>
                  {SEVERITIES.map((s) => <td key={s} className="num">{r.by_severity[s]}</td>)}
                </tr>
              ))}
            </tbody>
          </table></div>
        </section>

        <section className="card">
          <h2>Reglas que más bloquean</h2>
          {summary?.top_rules.length ? (
            <ol className="rules">
              {summary.top_rules.map((r) => (
                <li key={r.rule}><code>{r.rule}</code><span className="num">{r.count}</span></li>
              ))}
            </ol>
          ) : <p className="muted">Sin bloqueos recientes.</p>}
        </section>
      </div>

      {detail && (
        <section className="card">
          <div className="chart-head">
            <h2>
              Ejecución #{detail.id} · {detail.repo} · {fmtDate(detail.created_at)}
              {detail.run_url && <> · <a href={detail.run_url} target="_blank" rel="noreferrer">ver en GitHub</a></>}
            </h2>
            <label><input type="checkbox" checked={onlyBlocking} onChange={(e) => setOnlyBlocking(e.target.checked)} /> Solo los que bloquean</label>
          </div>
          {detail.new_since_previous !== null && (
            <p className="muted">Frente a la ejecución anterior: {detail.new_since_previous} nuevos · {detail.fixed_since_previous} corregidos</p>
          )}
          <div className="tbl-scroll"><table className="tbl">
            <thead>
              <tr><th>Estado</th><th>Severidad</th><th>Escáner</th><th>Dónde</th><th>Regla</th><th>Qué / arreglo</th></tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.fingerprint}>
                  <td>{STATUS_LABEL[f.status]}{f.is_new && <span className="badge">nuevo</span>}</td>
                  <td>{f.severity === "info" ? "Info" : SEV_LABEL[f.severity]}</td>
                  <td>{f.tool}</td>
                  <td><code>{f.category === "dependency" ? f.file : `${f.file}:${f.line}`}</code></td>
                  <td><code>{f.rule_id.split(".").slice(-1)[0]}</code></td>
                  <td>
                    {f.package ? `${f.package} ${f.installed_version ?? ""}` : f.title.split(". ")[0]}
                    {f.fix && f.category === "dependency" && <span className="muted"> → {f.fix}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
        </section>
      )}
    </div>
  );
}

function Tile({ label, value, sub }: { label: string; value: string | number; sub?: string }) {
  return (
    <div className="tile">
      <span className="tile-label">{label}</span>
      <span className="tile-value">{value}</span>
      {sub && <span className="muted small">{sub}</span>}
    </div>
  );
}
