import { useRef } from 'react'
import { useGSAP } from '@gsap/react'
import gsap from 'gsap'
import type { RealAnalysisBundle } from '../lib/demoApi'
import './ResourceAnalyticsCharts.css'

gsap.registerPlugin(useGSAP)

function RadarChart({ axes }: { axes: Array<{ axis: string; value: number }> }) {
  const cx = 120
  const cy = 110
  const maxR = 72
  const n = axes.length
  if (n < 3) return null

  const pointAt = (index: number, ratio: number) => {
    const angle = -Math.PI / 2 + (2 * Math.PI * index) / n
    return {
      x: cx + Math.cos(angle) * maxR * ratio,
      y: cy + Math.sin(angle) * maxR * ratio,
    }
  }

  const ringPoints = (ratio: number) =>
    axes.map((_, i) => {
      const p = pointAt(i, ratio)
      return `${p.x.toFixed(1)},${p.y.toFixed(1)}`
    }).join(' ')

  const dataPoints = axes.map((item, i) => {
    const p = pointAt(i, Math.max(0.06, Math.min(1, item.value / 100)))
    return `${p.x.toFixed(1)},${p.y.toFixed(1)}`
  }).join(' ')

  return (
    <div className="va-radar-wrap">
      <svg className="va-radar-svg" viewBox="0 0 240 220" role="img" aria-label="Inspection signal radar chart">
        {[0.33, 0.66, 1].map((r) => (
          <polygon key={r} className="va-radar-grid" points={ringPoints(r)} />
        ))}
        {axes.map((_, i) => {
          const edge = pointAt(i, 1)
          return <line key={i} className="va-radar-axis" x1={cx} y1={cy} x2={edge.x} y2={edge.y} />
        })}
        <polygon className="va-radar-poly" points={dataPoints} />
        {axes.map((item, i) => {
          const labelPt = pointAt(i, 1.24)
          return (
            <text
              key={item.axis}
              className="va-radar-label"
              x={labelPt.x}
              y={labelPt.y}
              textAnchor="middle"
              dominantBaseline="middle"
            >
              {item.axis}
            </text>
          )
        })}
      </svg>
    </div>
  )
}

export function ResourceAnalyticsCharts({ data }: { data: RealAnalysisBundle }) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const va = data.visual_analytics

  useGSAP(() => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
    gsap.fromTo('.va-bar-fill', { scaleX: 0 }, { scaleX: 1, duration: 0.55, stagger: 0.06, ease: 'power2.out' })
  }, { scope: wrapRef, dependencies: [data.analysis_type, va?.risk_index, va?.ocr_confidence] })

  if (!va) return null

  const riskIdx = va.risk_index
  const circumference = 2 * Math.PI * 44
  const arcOffset = riskIdx !== null ? circumference * (1 - Math.max(0, Math.min(100, riskIdx)) / 100) : circumference

  return (
    <section className="va-wrap" ref={wrapRef} aria-label="Visual risk analytics">
      <div className="va-head">
        <span>Visual Evidence Analytics</span>
        <small>{va.risk_index_label}</small>
      </div>

      <div className="va-grid">
        <div className="va-card">
          <span className="va-card__label">Evidence Risk Indicator</span>
          <div className="va-gauge">
            <svg viewBox="0 0 110 110" aria-label={`Risk index ${riskIdx ?? 'Insufficient data'}`}>
              <circle className="va-gauge__bg" cx="55" cy="55" r="44" />
              {riskIdx !== null && (
                <circle
                  className={`va-gauge__fill va-gauge__fill--${data.risk_level}`}
                  cx="55"
                  cy="55"
                  r="44"
                  strokeDasharray={circumference}
                  strokeDashoffset={arcOffset}
                  transform="rotate(-90 55 55)"
                />
              )}
              <text className="va-gauge__val" x="55" y="54" textAnchor="middle" dominantBaseline="middle">
                {riskIdx !== null ? riskIdx : '—'}
              </text>
              <text className="va-gauge__sub" x="55" y="74" textAnchor="middle">
                {riskIdx !== null ? `${data.risk_level.toUpperCase()}` : 'INSUFFICIENT'}
              </text>
            </svg>
          </div>

          {typeof va.ocr_confidence === 'number' && (
            <div className="va-bar-row">
              <div className="va-bar-row__top">
                <strong>OCR Extraction Confidence</strong>
                <span>{va.ocr_confidence}%</span>
              </div>
              <div className="va-bar-track">
                <div className="va-bar-fill" style={{ width: `${va.ocr_confidence}%` }} />
              </div>
              <span className="va-bar-detail">Text legibility estimate only — NOT a fraud score</span>
            </div>
          )}

          {typeof va.field_completeness_pct === 'number' && data.analysis_type === 'payment_screenshot' && (
            <div className="va-bar-row">
              <div className="va-bar-row__top">
                <strong>Receipt Field Completeness</strong>
                <span>{va.field_completeness_pct}%</span>
              </div>
              <div className="va-bar-track">
                <div className="va-bar-fill" style={{ width: `${va.field_completeness_pct}%` }} />
              </div>
            </div>
          )}

          {va.radar_axes && va.radar_axes.length >= 3 && (
            <RadarChart axes={va.radar_axes} />
          )}
        </div>

        <div className="va-card">
          <span className="va-card__label">Signal Strength Breakdown</span>
          {va.signal_bars.length > 0 ? (
            <div className="va-bars">
              {va.signal_bars.map((bar) => (
                <div className="va-bar-row" key={bar.label}>
                  <div className="va-bar-row__top">
                    <strong>{bar.label}</strong>
                    <span>
                      {bar.status === 'not_performed'
                        ? 'NOT PERFORMED'
                        : bar.value === null || bar.status === 'unavailable'
                          ? 'UNAVAILABLE'
                          : bar.value === 0 && bar.status === 'no_evidence_found'
                            ? '0/100 (NO EVIDENCE)'
                            : bar.value === 0 && bar.status === 'zero_risk_detected'
                              ? '0/100 (CLEAN)'
                              : `${bar.value}/100`}
                    </span>
                  </div>
                  <div className="va-bar-track">
                    <div
                      className={`va-bar-fill${bar.value !== null && bar.value >= 70 ? ' va-bar-fill--high' : bar.value !== null && bar.value >= 30 ? ' va-bar-fill--med' : ''}`}
                      style={{ width: `${bar.value === null ? 0 : Math.max(0, Math.min(100, bar.value))}%` }}
                    />
                  </div>
                  <span className="va-bar-detail">{bar.detail}</span>
                </div>
              ))}
            </div>
          ) : (
            <p style={{ margin: 0, color: 'var(--va-muted)', fontSize: '0.8rem' }}>
              Insufficient extracted evidence to plot signal bars.
            </p>
          )}

          {va.indicator_categories && (
            <div style={{ marginTop: '0.4rem' }}>
              <span className="va-card__label" style={{ display: 'block', marginBottom: '0.4rem' }}>
                Extracted Indicator Categories
              </span>
              <div className="va-pills">
                {va.indicator_categories.map((cat) => (
                  <span className="va-pill" key={cat.label}>
                    <span>{cat.label}</span>
                    <strong>{cat.count}</strong>
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  )
}
