import { useEffect, useMemo, useRef, useState } from 'react'
import { useGSAP } from '@gsap/react'
import gsap from 'gsap'
import { AlertTriangle, ArrowRight, CheckCircle2, Info, ShieldAlert } from 'lucide-react'
import type { ScamDnaAnalyzeResponse, ScamDnaGraphEdge, ScamDnaGraphNode } from '../lib/demoApi'
import './ScamDnaIntelPanel.css'

gsap.registerPlugin(useGSAP)

function shortLabel(text: string, max = 24) {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text
}

interface Positioned {
  node: ScamDnaGraphNode
  x: number
  y: number
}

function layoutGraph(nodes: ScamDnaGraphNode[]): { items: Positioned[]; width: number; height: number } {
  const focal = nodes.filter((n) => n.type === 'new_report')
  const ids = nodes.filter((n) => n.type === 'identifier')
  const others = nodes.filter((n) => n.type === 'historical_report' || n.type === 'demo_incident')

  const maxRows = Math.max(1, ids.length, others.length)
  const width = 680
  const height = Math.max(290, Math.min(520, 110 + maxRows * 86))
  const padY = 58
  const span = Math.max(1, height - padY * 2)

  const col = (list: ScamDnaGraphNode[], x: number) =>
    list.map((node, i) => ({
      node,
      x,
      y: list.length === 1 ? height / 2 : padY + (span * i) / (list.length - 1),
    }))

  return {
    items: [
      ...col(focal, 108),
      ...col(ids, 340),
      ...col(others, ids.length ? 565 : 475),
    ],
    width,
    height,
  }
}

export function ScamDnaMiniGraph({
  nodes,
  edges,
  heading = 'How this connects to reported incidents',
}: {
  nodes: ScamDnaGraphNode[]
  edges: ScamDnaGraphEdge[]
  heading?: string
}) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(nodes[0]?.id ?? null)
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null)
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null)

  const layout = useMemo(() => layoutGraph(nodes), [nodes])
  const posMap = useMemo(() => new Map(layout.items.map((p) => [p.node.id, p])), [layout])
  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes])
  const activeEdge = useMemo(() => edges.find((e) => e.id === selectedEdgeId) ?? null, [edges, selectedEdgeId])
  const selectedNode = (selectedNodeId ? nodeMap.get(selectedNodeId) : null) ?? nodes[0] ?? null
  const focusId = hoveredNodeId ?? (activeEdge ? null : selectedNodeId)

  const graphSignature = useMemo(
    () => `${nodes.map((n) => n.id).join(',')}|${edges.map((e) => e.id).join(',')}`,
    [nodes, edges],
  )

  useEffect(() => {
    setSelectedNodeId(nodes[0]?.id ?? null)
    setSelectedEdgeId(null)
    setHoveredNodeId(null)
  }, [graphSignature, nodes])

  useGSAP(() => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
    const exact = gsap.utils.toArray<SVGPathElement>('.intel-edge--exact', wrapRef.current)
    exact.forEach((p) => {
      const len = p.getTotalLength()
      gsap.fromTo(p, { strokeDasharray: `${len} ${len}`, strokeDashoffset: len }, { strokeDashoffset: 0, duration: 0.7, ease: 'power2.out', overwrite: true })
    })
    gsap.fromTo('.intel-edge--similarity', { autoAlpha: 0 }, { autoAlpha: 1, duration: 0.5, ease: 'power2.out', overwrite: true })
    gsap.fromTo('.intel-node', { autoAlpha: 0, scale: 0.86, transformOrigin: 'center center' }, { autoAlpha: 1, scale: 1, duration: 0.34, stagger: 0.05, ease: 'back.out(1.4)', overwrite: true })
  }, { scope: wrapRef, dependencies: [graphSignature] })

  if (!nodes.length || !edges.length) return null

  return (
    <div className="intel-graph-box" ref={wrapRef}>
      <div className="intel-graph-head">
        <span>{heading}</span>
        <span>{edges.length} CONNECTION{edges.length === 1 ? '' : 'S'}</span>
      </div>

      <div className="intel-graph-body">
        <div className="intel-graph-svg-wrap">
          <svg
            className="intel-graph-svg"
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            role="img"
            aria-label="Interactive Scam DNA relationship graph showing matched historical incidents and shared identifiers"
          >
            <g>
              {edges.map((edge) => {
                const a = posMap.get(edge.source)
                const b = posMap.get(edge.target)
                if (!a || !b) return null
                const isActive = activeEdge?.id === edge.id || (!activeEdge && focusId !== null && (edge.source === focusId || edge.target === focusId))
                const isDimmed = (activeEdge && activeEdge.id !== edge.id) || (!activeEdge && focusId !== null && !isActive)
                const d =
                  edge.match_type === 'similarity'
                    ? `M ${a.x} ${a.y} Q ${(a.x + b.x) / 2} ${(a.y + b.y) / 2 - 38} ${b.x} ${b.y}`
                    : `M ${a.x} ${a.y} L ${b.x} ${b.y}`
                return (
                  <g key={edge.id}>
                    <path d={d} className={`intel-edge intel-edge--${edge.match_type}${isActive ? ' is-active' : ''}${isDimmed ? ' is-dimmed' : ''}`} />
                    <path
                      d={d}
                      className="intel-edge-hit"
                      role="button"
                      tabIndex={0}
                      aria-label={`Inspect ${edge.match_type} connection: ${edge.explanation}`}
                      onClick={() => setSelectedEdgeId(edge.id)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          setSelectedEdgeId(edge.id)
                        }
                      }}
                    />
                  </g>
                )
              })}
            </g>

            <g>
              {layout.items.map(({ node, x, y }) => {
                const isSelected = !activeEdge && selectedNodeId === node.id
                const isDimmed = activeEdge
                  ? activeEdge.source !== node.id && activeEdge.target !== node.id
                  : false
                if (node.type === 'identifier') {
                  return (
                    <g
                      key={node.id}
                      className={`intel-node${isSelected ? ' is-selected' : ''}${isDimmed ? ' is-dimmed' : ''}`}
                      transform={`translate(${x} ${y})`}
                      role="button"
                      tabIndex={0}
                      aria-label={`Shared identifier ${node.label}`}
                      onClick={() => { setSelectedEdgeId(null); setSelectedNodeId(node.id) }}
                      onMouseEnter={() => setHoveredNodeId(node.id)}
                      onMouseLeave={() => setHoveredNodeId(null)}
                    >
                      <rect className="intel-node__diamond" x="-14" y="-14" width="28" height="28" transform="rotate(45)" />
                      <rect className="intel-node__bg" x="-78" y="22" width="156" height="24" />
                      <text className="intel-node__id-text" textAnchor="middle" y="33">{shortLabel(node.label, 25)}</text>
                      <text className="intel-node__sub" textAnchor="middle" y="43">{(node.attribute ?? 'ID').replace('_', ' ').toUpperCase()}</text>
                    </g>
                  )
                }

                const kindClass = node.type === 'new_report' ? 'intel-node--focal' : node.is_demo ? 'intel-node--demo' : ''
                return (
                  <g
                    key={node.id}
                    className={`intel-node ${kindClass}${isSelected ? ' is-selected' : ''}${isDimmed ? ' is-dimmed' : ''}`}
                    transform={`translate(${x} ${y})`}
                    role="button"
                    tabIndex={0}
                    aria-label={`${node.code}: ${node.label}`}
                    onClick={() => { setSelectedEdgeId(null); setSelectedNodeId(node.id) }}
                    onMouseEnter={() => setHoveredNodeId(node.id)}
                    onMouseLeave={() => setHoveredNodeId(null)}
                  >
                    <circle className="intel-node__circle" r="22" />
                    <text className="intel-node__code" textAnchor="middle" y="3">{shortLabel(node.code, 8)}</text>
                    <rect className="intel-node__bg" x="-78" y="27" width="156" height="25" />
                    <text className="intel-node__label" textAnchor="middle" y="38">{shortLabel(node.label, 22)}</text>
                    <text className="intel-node__sub" textAnchor="middle" y="49">
                      {node.type === 'new_report' ? 'CHECKED ITEM' : node.is_demo ? 'SYNTHETIC SAMPLE' : 'REVIEWED REPORT'}
                    </text>
                  </g>
                )
              })}
            </g>
          </svg>
        </div>

        <aside className="intel-graph-side" aria-live="polite">
          {activeEdge ? (
            <>
              <span className="intel-graph-side__kicker">
                {activeEdge.match_type === 'exact' ? 'EXACT MATCH LINK' : 'SIMILAR PATTERN LINK'}
              </span>
              <h5>{activeEdge.shared_attributes[0] ?? 'Shared attribute'}</h5>
              <p>{activeEdge.explanation}</p>
            </>
          ) : selectedNode ? (
            <>
              <span className="intel-graph-side__kicker">
                {selectedNode.type === 'new_report'
                  ? 'ITEM BEING CHECKED'
                  : selectedNode.type === 'identifier'
                    ? 'SHARED IDENTIFIER'
                    : selectedNode.is_demo
                      ? 'SYNTHETIC SAMPLE'
                      : 'REVIEWED REPORT'}
              </span>
              <h5>{selectedNode.label}</h5>
              {selectedNode.summary && <p>{selectedNode.summary}</p>}
              {selectedNode.type !== 'identifier' && (
                <p>
                  {selectedNode.category ? `Category: ${selectedNode.category}` : ''}
                  {selectedNode.platform ? ` · ${selectedNode.platform}` : ''}
                </p>
              )}
              <p>Click any connecting line to see why two items are linked.</p>
            </>
          ) : (
            <p>Select a node or line to inspect the connection.</p>
          )}
        </aside>
      </div>

      <div className="intel-graph-legend">
        <span className="intel-legend-item"><i className="intel-legend-dot" aria-hidden="true" /> Checked item</span>
        <span className="intel-legend-item"><i className="intel-legend-diamond" aria-hidden="true" /> Shared identifier</span>
        <span className="intel-legend-item"><i className="intel-legend-line" aria-hidden="true" /> Exact match</span>
        <span className="intel-legend-item"><i className="intel-legend-line intel-legend-line--sim" aria-hidden="true" /> Similar pattern</span>
      </div>
    </div>
  )
}

export function ScamDnaIntelPanel({
  result,
  loading,
  error,
}: {
  result: ScamDnaAnalyzeResponse | null
  loading: boolean
  error: string
}) {
  if (loading) {
    return (
      <div className="intel-panel" role="status">
        <div className="intel-banner intel-banner--unavailable">
          <div className="intel-banner__title-row">
            <Info size={16} aria-hidden="true" />
            <span>Checking against Scam DNA historical intelligence…</span>
          </div>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="intel-panel" role="alert">
        <div className="intel-banner intel-banner--unavailable">
          <div className="intel-banner__title-row">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>Historical Scam DNA matching unavailable</span>
          </div>
          <h4>We could not complete historical intelligence matching.</h4>
          <p>{error} Do not treat this as a safe result.</p>
        </div>
      </div>
    )
  }

  if (!result) return null

  const { risk, matches, graph, pool_counts } = result
  const hasMatches = risk.level !== 'none' && matches.length > 0

  return (
    <div className="intel-panel" role="region" aria-label="Scam DNA intelligence result">
      <div className={`intel-banner intel-banner--${risk.level}`}>
        <div className="intel-banner__top">
          <span className="intel-banner__title-row">
            {hasMatches ? <ShieldAlert size={16} aria-hidden="true" /> : <CheckCircle2 size={16} aria-hidden="true" />}
            <span>{hasMatches ? 'Scam DNA Intelligence Warning' : 'Scam DNA Check Complete'}</span>
          </span>
          <div className="intel-badges">
            <span className={`intel-badge intel-badge--${risk.level}`}>Risk: {risk.label}</span>
            {risk.uses_synthetic_samples && (
              <span className="intel-badge intel-badge--sample">Includes Synthetic Sample</span>
            )}
          </div>
        </div>

        <h4>{hasMatches ? 'Similar scam previously reported.' : risk.headline}</h4>

        <div className="intel-why">
          <strong>{hasMatches ? 'Why are we warning you?' : 'What this means'}</strong>
          <p>{hasMatches ? `${risk.headline} ${risk.explanation}` : risk.explanation}</p>
        </div>

        <div className="intel-meta-strip">
          <span>GENUINE REVIEWED CHECKED: {pool_counts.genuine_reviewed_checked}</span>
          <span>SYNTHETIC SAMPLES CHECKED: {pool_counts.synthetic_samples_checked}</span>
          <span>MATCHED INCIDENTS: {risk.matched_incident_count}</span>
        </div>
      </div>

      {hasMatches && (
        <>
          <div className="intel-matches" aria-label="Related historical incidents">
            {matches.map((match) => (
              <article
                className={`intel-match-card${match.has_exact_match ? ' intel-match-card--exact' : ''}`}
                key={match.candidate_id}
              >
                <div className="intel-match-card__head">
                  <strong>{match.candidate_title}</strong>
                  <div className="intel-match-card__tags">
                    <span className={`intel-badge ${match.has_exact_match ? 'intel-badge--high' : 'intel-badge--low'}`}>
                      {match.has_exact_match ? 'Exact Match' : 'Similar Pattern'}
                    </span>
                    {match.candidate_is_demo && (
                      <span className="intel-badge intel-badge--sample">Synthetic Sample</span>
                    )}
                  </div>
                </div>
                <ul className="intel-match-card__list">
                  {match.exact_matches.map((m) => (
                    <li key={`${m.attribute}-${m.value}`}><strong>Exact match:</strong> {m.explanation}</li>
                  ))}
                  {match.similarity_matches.map((m) => (
                    <li key={m.attribute}><strong>Similar pattern:</strong> {m.explanation}</li>
                  ))}
                </ul>
                <a className="intel-match-card__link" href="/scam-dna">
                  Inspect on Scam DNA <ArrowRight size={13} aria-hidden="true" />
                </a>
              </article>
            ))}
          </div>

          <ScamDnaMiniGraph
            nodes={graph.nodes}
            edges={graph.edges}
            heading="Relationship graph for this check"
          />
        </>
      )}
    </div>
  )
}
