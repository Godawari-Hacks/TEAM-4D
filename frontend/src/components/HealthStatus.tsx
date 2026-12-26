import { useCallback, useEffect, useRef, useState } from 'react'
import { useGSAP } from '@gsap/react'
import gsap from 'gsap'
import { ArrowRight, Check, CircleAlert, LoaderCircle } from 'lucide-react'
import { apiBaseUrl, getHealth, type HealthResponse } from '../lib/api'
import { CyberButton } from './CyberButton'

type HealthState =
  | { kind: 'loading' }
  | { kind: 'connected'; data: HealthResponse }
  | { kind: 'disconnected'; message: string }

export function HealthStatus() {
  const signalRef = useRef<HTMLSpanElement>(null)
  const [health, setHealth] = useState<HealthState>({ kind: 'loading' })
  const [attempt, setAttempt] = useState(0)
  const [successTick, setSuccessTick] = useState(0)

  const checkHealth = useCallback(async (signal: AbortSignal) => {
    setHealth({ kind: 'loading' })
    try {
      const data = await getHealth(signal)
      if (data.status !== 'ok') throw new Error(`The API responded with status “${data.status}”.`)
      setHealth({ kind: 'connected', data })
      setSuccessTick((tick) => tick + 1)
    } catch (error) {
      if (signal.aborted) return
      const detail = error instanceof Error ? error.message : 'The request could not be completed.'
      setHealth({ kind: 'disconnected', message: `${detail} Start the FastAPI service and check VITE_API_BASE_URL (${apiBaseUrl}).` })
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    void checkHealth(controller.signal)
    return () => controller.abort()
  }, [attempt, checkHealth])

  useGSAP(
    () => {
      if (!successTick) return
      const media = gsap.matchMedia()
      media.add('(prefers-reduced-motion: no-preference)', () => {
      const particles = gsap.utils.toArray<HTMLElement>('.health-particle', signalRef.current)
      const angles = [-155, -105, -54, 24, 86, 145]
      gsap.fromTo(
        particles,
        { autoAlpha: 0, x: 0, y: 0, scale: 0.65 },
        {
          autoAlpha: 1,
          x: (index) => Math.cos((angles[index] * Math.PI) / 180) * 13,
          y: (index) => Math.sin((angles[index] * Math.PI) / 180) * 13,
          scale: 1,
          duration: 0.28,
          stagger: 0.025,
          ease: 'power2.out',
          yoyo: true,
          repeat: 1,
          onComplete: () => gsap.set(particles, { autoAlpha: 0, clearProps: 'transform' }),
        },
      )
      })
      return () => media.revert()
    },
    { scope: signalRef, dependencies: [successTick], revertOnUpdate: true },
  )

  return (
    <div className={`health-status health-status--${health.kind}`}>
      <span className="health-signal" ref={signalRef} aria-hidden="true">
        {health.kind === 'loading' && <LoaderCircle size={17} className="health-spinner" />}
        {health.kind === 'connected' && <Check size={17} />}
        {health.kind === 'disconnected' && <CircleAlert size={17} />}
        {health.kind === 'connected' && Array.from({ length: 6 }, (_, index) => <i className="health-particle" key={index} />)}
      </span>
      <div className="health-status-copy">
        <p className="health-status-title">
          {health.kind === 'loading' && 'Checking the backend'}
          {health.kind === 'connected' && 'Backend connected'}
          {health.kind === 'disconnected' && 'Backend disconnected'}
        </p>
        {health.kind === 'loading' ? (
          <span className="health-skeleton" aria-hidden="true"><i /><i /></span>
        ) : (
          <p className="health-status-detail" aria-live={health.kind === 'disconnected' ? 'assertive' : 'polite'} aria-atomic="true">
            {health.kind === 'connected' ? `${health.data.service} · ${health.data.status}` : health.message}
          </p>
        )}
        {health.kind === 'loading' && <span className="sr-only" aria-live="polite">Contacting the backend…</span>}
      </div>
      <CyberButton
        className="health-retry"
        type="button"
        onClick={() => setAttempt((current) => current + 1)}
        disabled={health.kind === 'loading'}
        aria-label="Check backend connection again"
        title="Check backend connection again"
      >
        <span>{health.kind === 'loading' ? 'WAIT' : 'RECHECK'}</span>
        <ArrowRight size={14} aria-hidden="true" />
      </CyberButton>
    </div>
  )
}
