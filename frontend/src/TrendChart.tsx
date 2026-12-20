import { useMemo, useState } from "react";
import { SEVERITIES, SEV_LABEL, fmtDate, type Sev, type TrendPoint } from "./api";

const W = 760;
const H = 240;
const PAD = { top: 12, right: 12, bottom: 28, left: 36 };

/** Barras apiladas por ejecución: hallazgos abiertos por severidad (rampa ordinal de un solo tono). */
export function TrendChart({ points, onSelect }: { points: TrendPoint[]; onSelect: (id: number) => void }) {
  const [hover, setHover] = useState<number | null>(null);
  const [asTable, setAsTable] = useState(false);

  const { max, ticks } = useMemo(() => {
    const m = Math.max(1, ...points.map((p) => SEVERITIES.reduce((s, k) => s + p[k], 0)));
    const step = Math.max(1, Math.ceil(m / 4 / 5) * 5);
    const top = Math.ceil(m / step) * step;
    return { max: top, ticks: Array.from({ length: top / step + 1 }, (_, i) => i * step) };
  }, [points]);

  if (!points.length) return <p className="muted">Todavía no hay ejecuciones. Sube un reporte o sincroniza con GitHub.</p>;

  const innerW = W - PAD.left - PAD.right;
  const innerH = H - PAD.top - PAD.bottom;
  const slot = innerW / points.length;
  const barW = Math.max(4, Math.min(28, slot * 0.6));
  const y = (v: number) => PAD.top + innerH - (v / max) * innerH;
  const hp = hover !== null ? points[hover] : null;

  return (
    <div className="viz-root">
      <div className="chart-head">
        <ul className="legend" aria-label="Leyenda">
          {SEVERITIES.map((s) => (
            <li key={s}>
              <span className={`sw sev-${s}`} aria-hidden />
              {SEV_LABEL[s]}
            </li>
          ))}
        </ul>
        <button className="link" onClick={() => setAsTable((v) => !v)}>
          {asTable ? "Ver gráfico" : "Ver como tabla"}
        </button>
      </div>
      {asTable ? (
        <table className="tbl">
          <thead>
            <tr>
              <th>Ejecución</th>
              <th>Decisión</th>
              {SEVERITIES.map((s) => (
                <th key={s} className="num">{SEV_LABEL[s]}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {points.map((p) => (
              <tr key={p.id}>
                <td>{fmtDate(p.created_at)}</td>
                <td>{p.decision === "blocked" ? "⛔ Bloqueado" : "✅ Aprobado"}</td>
                {SEVERITIES.map((s) => (
                  <td key={s} className="num">{p[s]}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div className="chart-wrap">
          <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Hallazgos abiertos por severidad en cada ejecución">
            {ticks.map((t) => (
              <g key={t}>
                <line x1={PAD.left} x2={W - PAD.right} y1={y(t)} y2={y(t)} className="grid" />
                <text x={PAD.left - 6} y={y(t) + 4} className="axis" textAnchor="end">{t}</text>
              </g>
            ))}
            {points.map((p, i) => {
              const cx = PAD.left + slot * i + slot / 2;
              let acc = 0;
              const segs = SEVERITIES.map((s) => {
                const v = p[s];
                const y0 = y(acc);
                acc += v;
                return { s, v, y0, y1: y(acc) };
              }).filter((g) => g.v > 0);
              return (
                <g key={p.id}>
                  {segs.map((g, k) => {
                    const h = Math.max(0, g.y0 - g.y1 - (k < segs.length - 1 ? 2 : 0));
                    const isTop = k === segs.length - 1;
                    return isTop ? (
                      <path key={g.s} className={`sev-${g.s as Sev}`}
                        d={roundTop(cx - barW / 2, g.y0 - h, barW, h, Math.min(4, h))} />
                    ) : (
                      <rect key={g.s} className={`sev-${g.s as Sev}`} x={cx - barW / 2} y={g.y0 - h} width={barW} height={h} />
                    );
                  })}
                  {p.decision === "blocked" && (
                    <text x={cx} y={H - 8} textAnchor="middle" className="axis" aria-label="bloqueado">⛔</text>
                  )}
                  <rect x={cx - slot / 2} y={PAD.top} width={slot} height={innerH + 20} fill="transparent"
                    onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}
                    onClick={() => onSelect(p.id)} style={{ cursor: "pointer" }}>
                    <title>{`${fmtDate(p.created_at)}: ${SEVERITIES.map((s) => `${SEV_LABEL[s]} ${p[s]}`).join(", ")}`}</title>
                  </rect>
                </g>
              );
            })}
            <line x1={PAD.left} x2={W - PAD.right} y1={y(0)} y2={y(0)} className="baseline" />
          </svg>
          {hp && hover !== null && (
            <div className="tooltip" style={{ left: `${((PAD.left + slot * hover + slot / 2) / W) * 100}%` }}>
              <strong>{fmtDate(hp.created_at)}</strong>
              <span>{hp.decision === "blocked" ? "⛔ Bloqueado" : "✅ Aprobado"}</span>
              {SEVERITIES.map((s) => (
                <span key={s} className="tt-row">
                  <i className={`sw sev-${s}`} aria-hidden /> {SEV_LABEL[s]} <b>{hp[s]}</b>
                </span>
              ))}
              <em>Clic para ver el detalle</em>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function roundTop(x: number, yTop: number, w: number, h: number, r: number) {
  if (h <= 0) return "";
  return `M${x},${yTop + h} V${yTop + r} Q${x},${yTop} ${x + r},${yTop} H${x + w - r} Q${x + w},${yTop} ${x + w},${yTop + r} V${yTop + h} Z`;
}
