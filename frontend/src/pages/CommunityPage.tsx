import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { useGSAP } from '@gsap/react'
import gsap from 'gsap'
import {
  ArrowDownRight,
  ArrowRight,
  Check,
  Info,
  LockKeyhole,
  MessageSquare,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react'
import { CyberButton } from '../components/CyberButton'
import { openDigitalSafetyAssistant } from '../lib/assistantEvents'
import {
  getMyCommunityReports,
  getPublicReviewedReports,
  submitCommunityReportWithEvidence,
  type CommunityReport,
} from '../lib/demoApi'
import './CommunityPage.css'

type ActiveTab = 'public' | 'mine'

const SCAM_CATEGORIES = ['Phishing', 'Impersonation', 'Advance fee', 'Marketplace', 'Other'] as const
const PLATFORMS = ['SMS', 'Social media', 'Messaging app', 'Website', 'Phone call', 'Other'] as const
type StatusFilter = 'all' | 'pending' | 'reviewed' | 'rejected'

type FormErrors = Partial<Record<'title' | 'scam_type' | 'platform' | 'district' | 'description', string>>

function prefersReducedMotion() {
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

export function CommunityPage({ isAuthenticated }: { isAuthenticated: boolean }) {
  const rootRef = useRef<HTMLDivElement>(null)
  const formRef = useRef<HTMLFormElement>(null)
  const submitPanelRef = useRef<HTMLElement>(null)
  const tabBarRef = useRef<HTMLDivElement>(null)
  const tabIndicatorRef = useRef<HTMLSpanElement>(null)
  const feedbackRef = useRef<HTMLDivElement>(null)
  const dialogBackdropRef = useRef<HTMLDivElement>(null)
  const dialogPanelRef = useRef<HTMLElement>(null)
  const lastTriggerRef = useRef<HTMLButtonElement | null>(null)
  const fetchAbortRef = useRef<AbortController | null>(null)

  const [reports, setReports] = useState<CommunityReport[]>([])
  const [publicReports, setPublicReports] = useState<CommunityReport[]>([])
  const [publicNotice, setPublicNotice] = useState('')
  const [publicError, setPublicError] = useState('')
  const [notice, setNotice] = useState('')
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')

  const [activeTab, setActiveTab] = useState<ActiveTab>(isAuthenticated ? 'mine' : 'public')
  const [query, setQuery] = useState('')
  const [categoryFilter, setCategoryFilter] = useState('all')
  const [platformFilter, setPlatformFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')

  const [selected, setSelected] = useState<CommunityReport | null>(null)
  const [highlightedId, setHighlightedId] = useState<string | null>(null)

  const [title, setTitle] = useState('')
  const [scamType, setScamType] = useState('')
  const [platform, setPlatform] = useState('')
  const [district, setDistrict] = useState('')
  const [incidentDate, setIncidentDate] = useState('')
  const [suspiciousUrl, setSuspiciousUrl] = useState('')
  const [suspiciousPhone, setSuspiciousPhone] = useState('')
  const [suspiciousEmail, setSuspiciousEmail] = useState('')
  const [suspiciousPaymentId, setSuspiciousPaymentId] = useState('')
  const [evidenceFiles, setEvidenceFiles] = useState<File[]>([])
  const [description, setDescription] = useState('')
  const [fieldErrors, setFieldErrors] = useState<FormErrors>({})
  const [submitting, setSubmitting] = useState(false)
  const [submitError, setSubmitError] = useState('')
  const [submitSuccess, setSubmitSuccess] = useState<{ message: string; reportId: string } | null>(null)

  const { contextSafe } = useGSAP({ scope: rootRef })

  const refresh = useCallback(async () => {
    fetchAbortRef.current?.abort()
    if (!isAuthenticated) {
      setReports([])
      setNotice('Sign in to view your submitted reports. No reviewed public reports are currently available.')
      setLoadError('')
      setLoading(false)
      return
    }
    const controller = new AbortController()
    fetchAbortRef.current = controller
    setLoading(true)
    try {
      const result = await getMyCommunityReports(50, 0, controller.signal)
      if (controller.signal.aborted) return
      setReports(result.reports)
      setNotice(result.notice)
      setLoadError('')
    } catch (failure) {
      if (controller.signal.aborted) return
      setLoadError(failure instanceof Error ? failure.message : 'Reports could not be loaded.')
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }, [isAuthenticated])

  useEffect(() => {
    void refresh()
    return () => fetchAbortRef.current?.abort()
  }, [isAuthenticated, refresh])

  useEffect(() => {
    const controller = new AbortController()
    getPublicReviewedReports(20, 0, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return
        setPublicReports(res.reports)
        setPublicNotice(res.notice)
        setPublicError('')
      })
      .catch((failure: unknown) => {
        if (!controller.signal.aborted) {
          setPublicError(failure instanceof Error ? failure.message : 'Public reports could not be loaded.')
        }
      })
    return () => controller.abort()
  }, [])

  useEffect(() => {
    setActiveTab(isAuthenticated ? 'mine' : 'public')
  }, [isAuthenticated])

  useEffect(() => {
    if (!isAuthenticated || window.location.hash !== '#submit-report') return
    const section = submitPanelRef.current
    if (!section) return
    section.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: 'start' })
    document.getElementById('report-title')?.focus({ preventScroll: true })
  }, [isAuthenticated])

  // Page entrance choreography (runs once on mount)
  useGSAP(() => {
    const media = gsap.matchMedia()
    media.add('(prefers-reduced-motion: no-preference)', () => {
      const tl = gsap.timeline({ defaults: { ease: 'power3.out' } })
      tl.from('.community-hero__eyebrow', { autoAlpha: 0, x: -12, duration: 0.35 })
        .from('.community-hero__line', { yPercent: 108, duration: 0.68, stagger: 0.09, ease: 'power4.out' }, '-=0.14')
        .from('.community-hero__lede, .community-hero__actions', { autoAlpha: 0, y: 12, duration: 0.42, stagger: 0.08 }, '-=0.34')
        .from('.community-hero__brief', { clipPath: 'inset(0 0 100% 0)', autoAlpha: 0, duration: 0.56, ease: 'power3.inOut' }, '-=0.45')
        .from('.community-stat', { autoAlpha: 0, y: 12, duration: 0.36, stagger: 0.055 }, '-=0.22')
        .from('.community-notice', { autoAlpha: 0, x: -10, duration: 0.34 }, '-=0.16')
        .from('.community-registry, .community-submit-panel', { autoAlpha: 0, y: 16, duration: 0.46, stagger: 0.09 }, '-=0.18')
    })
    return () => media.revert()
  }, { scope: rootRef })

  // Form focus underline tracks (rebinds when form mounts/unmounts)
  useGSAP((_, makeSafe) => {
    const form = formRef.current
    if (!form) return
    const focusIn = makeSafe?.((event: Event) => {
      const shell = (event.target as HTMLElement).closest<HTMLElement>('.community-input-shell')
      const track = shell?.querySelector<HTMLElement>('.community-input-track')
      if (!track) return
      if (prefersReducedMotion()) gsap.set(track, { scaleX: 1 })
      else gsap.to(track, { scaleX: 1, duration: 0.24, ease: 'power2.out', overwrite: true })
    })
    const focusOut = makeSafe?.((event: Event) => {
      const shell = (event.target as HTMLElement).closest<HTMLElement>('.community-input-shell')
      const track = shell?.querySelector<HTMLElement>('.community-input-track')
      if (!track) return
      if (prefersReducedMotion()) gsap.set(track, { scaleX: 0 })
      else gsap.to(track, { scaleX: 0, duration: 0.2, ease: 'power2.inOut', overwrite: true })
    })
    if (focusIn && focusOut) {
      form.addEventListener('focusin', focusIn)
      form.addEventListener('focusout', focusOut)
    }
    return () => {
      if (focusIn && focusOut) {
        form.removeEventListener('focusin', focusIn)
        form.removeEventListener('focusout', focusOut)
      }
    }
  }, { scope: rootRef, dependencies: [isAuthenticated] })

  // Sliding tab indicator
  useGSAP(() => {
    const bar = tabBarRef.current
    const indicator = tabIndicatorRef.current
    if (!bar || !indicator) return
    const activeButton = bar.querySelector<HTMLButtonElement>('.community-tab.is-active')
    if (!activeButton) return
    const x = activeButton.offsetLeft
    const width = activeButton.offsetWidth
    if (prefersReducedMotion()) gsap.set(indicator, { x, width })
    else gsap.to(indicator, { x, width, duration: 0.3, ease: 'power3.out', overwrite: true })
  }, { scope: rootRef, dependencies: [activeTab, reports.length, isAuthenticated] })

  // Animate panel swap on tab change
  useGSAP(() => {
    if (prefersReducedMotion()) return
    gsap.fromTo('.community-panel', { autoAlpha: 0, y: 8 }, { autoAlpha: 1, y: 0, duration: 0.26, ease: 'power2.out', overwrite: true })
  }, { scope: rootRef, dependencies: [activeTab] })

  // Subtle stagger when filtered rows update
  const categoryOptions = useMemo(() => [...new Set([...SCAM_CATEGORIES, ...reports.map((report) => report.scam_type)])], [reports])
  const platformOptions = useMemo(() => [...new Set([...PLATFORMS, ...reports.map((report) => report.platform)])], [reports])

  const visibleReports = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return reports.filter((report) => {
      const matchesQuery =
        !needle ||
        `${report.title} ${report.scam_type} ${report.platform} ${report.district} ${report.description} ${report.id}`
          .toLowerCase()
          .includes(needle)
      const matchesCategory = categoryFilter === 'all' || report.scam_type === categoryFilter
      const matchesPlatform = platformFilter === 'all' || report.platform === platformFilter
      const matchesStatus = statusFilter === 'all' || report.status === statusFilter
      return matchesQuery && matchesCategory && matchesPlatform && matchesStatus
    })
  }, [reports, query, categoryFilter, platformFilter, statusFilter])

  const visibleIdsKey = useMemo(() => visibleReports.map((r) => r.id).join('|'), [visibleReports])

  useGSAP(() => {
    if (activeTab !== 'mine' || loading || prefersReducedMotion()) return
    const rows = gsap.utils.toArray<HTMLElement>('.community-row', rootRef.current)
    if (!rows.length) return
    gsap.fromTo(
      rows,
      { autoAlpha: 0, y: 9 },
      { autoAlpha: 1, y: 0, duration: 0.28, stagger: 0.035, ease: 'power2.out', clearProps: 'transform', overwrite: true },
    )
  }, { scope: rootRef, dependencies: [activeTab, loading, visibleIdsKey] })

  // Feedback banner entrance
  useGSAP(() => {
    if (!feedbackRef.current || prefersReducedMotion()) return
    gsap.fromTo(feedbackRef.current, { autoAlpha: 0, y: 8 }, { autoAlpha: 1, y: 0, duration: 0.28, ease: 'power2.out' })
  }, { scope: rootRef, dependencies: [submitError, submitSuccess] })

  // Dialog entrance
  useGSAP(() => {
    if (!selected || prefersReducedMotion()) return
    if (dialogBackdropRef.current) gsap.fromTo(dialogBackdropRef.current, { autoAlpha: 0 }, { autoAlpha: 1, duration: 0.22, ease: 'power2.out' })
    if (dialogPanelRef.current) {
      gsap.fromTo(
        dialogPanelRef.current,
        { autoAlpha: 0, y: 18, scale: 0.985 },
        { autoAlpha: 1, y: 0, scale: 1, duration: 0.3, ease: 'power3.out' },
      )
    }
  }, { scope: rootRef, dependencies: [selected] })

  const closeDialog = contextSafe(() => {
    if (!selected) return
    const finish = () => {
      setSelected(null)
      lastTriggerRef.current?.focus({ preventScroll: true })
    }
    if (prefersReducedMotion() || !dialogPanelRef.current || !dialogBackdropRef.current) {
      finish()
      return
    }
    gsap.to(dialogPanelRef.current, { autoAlpha: 0, y: 10, scale: 0.99, duration: 0.16, ease: 'power2.in' })
    gsap.to(dialogBackdropRef.current, { autoAlpha: 0, duration: 0.18, ease: 'power2.in', onComplete: finish })
  })

  useEffect(() => {
    if (!selected) return
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') closeDialog()
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [selected, closeDialog])

  function openReportDetail(report: CommunityReport, trigger: HTMLButtonElement) {
    lastTriggerRef.current = trigger
    setSelected(report)
  }

  function jumpToSubmitForm() {
    if (!isAuthenticated) {
      window.location.assign('/login?next=%2Fcommunity-reports%23submit-report')
      return
    }
    submitPanelRef.current?.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: 'start' })
    window.setTimeout(() => document.getElementById('report-title')?.focus({ preventScroll: true }), prefersReducedMotion() ? 0 : 250)
  }

  function clearFilters() {
    setQuery('')
    setCategoryFilter('all')
    setPlatformFilter('all')
    setStatusFilter('all')
  }

  function validateForm(): FormErrors {
    const errors: FormErrors = {}
    if (title.trim().length < 5) errors.title = 'Enter at least 5 characters summarizing what happened.'
    else if (title.trim().length > 160) errors.title = 'Keep the title under 160 characters.'
    if (!scamType) errors.scam_type = 'Choose a scam category.'
    if (!platform) errors.platform = 'Choose the platform where it occurred.'
    if (district.trim().length < 2) errors.district = 'Enter a district name (at least 2 characters).'
    else if (district.trim().length > 100) errors.district = 'Keep the district under 100 characters.'
    if (description.trim().length < 20) errors.description = 'Describe the approach in at least 20 characters without personal data.'
    else if (description.trim().length > 3000) errors.description = 'Keep the description under 3,000 characters.'
    return errors
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (submitting) return
    setSubmitError('')
    setSubmitSuccess(null)
    const errors = validateForm()
    setFieldErrors(errors)
    if (Object.keys(errors).length > 0) {
      const firstInvalid = Object.keys(errors)[0]
      document.getElementById(`report-${firstInvalid}`)?.focus()
      return
    }

    setSubmitting(true)
    try {
      const formData = new FormData()
      formData.append('title', title.trim())
      formData.append('scam_type', scamType)
      formData.append('platform', platform)
      formData.append('district', district.trim())
      formData.append('description', description.trim())
      formData.append('incident_date', incidentDate)
      formData.append('suspicious_url', suspiciousUrl.trim())
      formData.append('suspicious_phone', suspiciousPhone.trim())
      formData.append('suspicious_email', suspiciousEmail.trim())
      formData.append('suspicious_payment_id', suspiciousPaymentId.trim())
      evidenceFiles.forEach((f) => formData.append('files', f))

      const result = await submitCommunityReportWithEvidence(formData)
      setSubmitSuccess({ message: result.message, reportId: result.report.id })
      setHighlightedId(result.report.id)
      setTitle('')
      setScamType('')
      setPlatform('')
      setDistrict('')
      setIncidentDate('')
      setSuspiciousUrl('')
      setSuspiciousPhone('')
      setSuspiciousEmail('')
      setSuspiciousPaymentId('')
      setEvidenceFiles([])
      setDescription('')
      setFieldErrors({})
      setActiveTab('mine')
      clearFilters()
      await refresh()
    } catch (failure) {
      setSubmitError(failure instanceof Error ? failure.message : 'Report could not be submitted.')
    } finally {
      setSubmitting(false)
    }
  }

  const pendingCount = useMemo(() => reports.filter((r) => r.status === 'pending').length, [reports])
  const reviewedCount = useMemo(() => reports.filter((r) => r.status === 'reviewed').length, [reports])
  const rejectedCount = useMemo(() => reports.filter((r) => r.status === 'rejected').length, [reports])
  const hasActiveFilters = Boolean(query.trim()) || categoryFilter !== 'all' || platformFilter !== 'all' || statusFilter !== 'all'

  return (
    <>
      <main className="page-main feature-page community-product-page" id="main-content" tabIndex={-1}>
        <div className="page-marker"><span>CN</span><span>COMMUNITY REPORTS / MODERATED</span><i /></div>

        <div className="community-v2" ref={rootRef}>
          {/* Hero */}
          <header className="community-hero">
            <div className="community-hero__copy">
              <p className="community-hero__eyebrow"><i aria-hidden="true" /> MODERATED REPORTING / NEPAL</p>
              <h1 className="community-hero__title">
                <span className="community-hero__line-mask"><span className="community-hero__line">COMMUNITY</span></span>
                <span className="community-hero__line-mask"><span className="community-hero__line"><em>INTELLIGENCE.</em></span></span>
              </h1>
              <p className="community-hero__lede">
                Submit suspicious scam incidents and track the moderation status of your own reports.
                New submissions stay private and pending review — they never become trusted public warnings automatically.
              </p>
              <div className="community-hero__actions">
                <CyberButton className="action community-cta-primary" onClick={jumpToSubmitForm}>
                  <span>{isAuthenticated ? 'Report a scam' : 'Sign in to report a scam'}</span>
                  <ArrowDownRight size={16} aria-hidden="true" />
                </CyberButton>
                <a className="community-hero__secondary" href="/scam-dna">
                  Explore Scam DNA <ArrowRight size={15} aria-hidden="true" />
                </a>
              </div>
            </div>

            <aside className="community-hero__brief" aria-label="Backend capability status">
              <div className="community-brief__head">
                <span>CHANNEL STATUS</span>
                <span className="community-brief__status"><i aria-hidden="true" /> LIMITED</span>
              </div>
              <div className="community-brief__row">
                <span>Public reviewed feed</span>
                <strong>{publicReports.length} APPROVED</strong>
              </div>
              <div className="community-brief__row">
                <span>Report storage</span>
                <strong>SUPABASE POSTGRES</strong>
              </div>
              <div className="community-brief__row">
                <span>Scam DNA extraction</span>
                <strong>ACTIVE (ON SUBMIT)</strong>
              </div>
              <div className="community-brief__row">
                <span>Evidence upload</span>
                <strong>PRIVATE STORAGE</strong>
              </div>
              <p className="community-brief__note">
                Only capabilities currently supported by the backend are active on this page.
              </p>
            </aside>
          </header>

          {/* Real Statistics Ledger */}
          <section className="community-stats" aria-label="Current report counts">
            <article className="community-stat">
              <span className="community-stat__label">Public Reviewed</span>
              <strong className="community-stat__value">{publicReports.length}</strong>
              <span className="community-stat__detail">Approved genuine community reports only</span>
            </article>
            <article className="community-stat">
              <span className="community-stat__label">My Submissions</span>
              <strong className="community-stat__value community-stat__value--accent">
                {isAuthenticated ? (loading ? '—' : reports.length) : '—'}
              </strong>
              <span className="community-stat__detail">
                {isAuthenticated ? 'Your reports stored in Supabase PostgreSQL' : 'Sign in to view your submitted reports'}
              </span>
            </article>
            <article className="community-stat">
              <span className="community-stat__label">Pending Review</span>
              <strong className="community-stat__value community-stat__value--pending">
                {isAuthenticated ? (loading ? '—' : pendingCount) : '—'}
              </strong>
              <span className="community-stat__detail">
                {isAuthenticated ? 'Private to your account until moderated' : 'Visible after signing in'}
              </span>
            </article>
            <article className="community-stat">
              <span className="community-stat__label">Reviewed / Rejected</span>
              <strong className="community-stat__value">
                {isAuthenticated ? (loading ? '—' : `${reviewedCount} / ${rejectedCount}`) : '—'}
              </strong>
              <span className="community-stat__detail">
                {isAuthenticated ? 'No moderation action endpoint active yet' : 'Visible after signing in'}
              </span>
            </article>
          </section>

          {/* Honest Notice */}
          <div className="community-notice" role="note">
            <Info size={17} aria-hidden="true" />
            <p>
              <strong>Storage &amp; privacy notice:</strong> {notice || 'New submissions remain private and pending review. No reviewed public reports are currently available.'}{' '}
              Reports submitted by signed-in users are saved to <strong>Supabase PostgreSQL</strong> as <code>pending</code> and remain private until reviewed.
              Protect victims — do not post personal phone numbers, credentials, OTPs, PINs, or unverified accusations against named individuals.
            </p>
          </div>

          {/* Main Workspace */}
          <div className="community-workspace">
            {/* Left: Public Feed & My Reports */}
            <section className="community-registry" aria-label="Reports registry">
              <div className="community-tabs-bar">
                <div className="community-tabs" role="tablist" aria-label="Report views" ref={tabBarRef}>
                  <button
                    type="button"
                    role="tab"
                    id="tab-public"
                    aria-selected={activeTab === 'public'}
                    aria-controls="panel-reports"
                    className={`community-tab${activeTab === 'public' ? ' is-active' : ''}`}
                    onClick={() => setActiveTab('public')}
                  >
                    Public Feed <span className="community-tab__count">{publicReports.length}</span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    id="tab-mine"
                    aria-selected={activeTab === 'mine'}
                    aria-controls="panel-reports"
                    className={`community-tab${activeTab === 'mine' ? ' is-active' : ''}`}
                    onClick={() => setActiveTab('mine')}
                  >
                    My Reports <span className="community-tab__count">{isAuthenticated ? reports.length : '—'}</span>
                  </button>
                  <span className="community-tab-indicator" ref={tabIndicatorRef} aria-hidden="true" />
                </div>

                {isAuthenticated && activeTab === 'mine' && (
                  <button
                    type="button"
                    className="community-refresh"
                    onClick={() => void refresh()}
                    disabled={loading}
                    aria-label="Refresh my reports"
                  >
                    <RefreshCw size={13} className={loading ? 'community-refresh__spin' : undefined} aria-hidden="true" />
                    Refresh
                  </button>
                )}
              </div>

              <div className="community-panel" id="panel-reports" role="tabpanel" aria-labelledby={activeTab === 'public' ? 'tab-public' : 'tab-mine'}>
                {activeTab === 'public' ? (
                  <div className="community-empty-state">
                    <span className="community-empty-state__tag">
                      APPROVED GENUINE REPORTS · {publicReports.length} PUBLISHED
                    </span>
                    <ShieldCheck size={24} strokeWidth={1.6} aria-hidden="true" />
                    <h2>{publicReports.length ? 'Approved community reports' : 'No approved genuine reports yet.'}</h2>
                    <p>{publicNotice || 'Pending and rejected submissions remain private. Only approved genuine reports appear publicly here.'}</p>

                    {publicError && (
                      <p className="community-feedback community-feedback--error" role="alert" style={{ width: '100%' }}>
                        {publicError}
                      </p>
                    )}

                    {publicReports.length > 0 && (
                      <div className="community-list" style={{ width: '100%' }}>
                        {publicReports.map((rep) => (
                          <button
                            type="button"
                            key={rep.id}
                            className="community-row"
                            onClick={(e) => openReportDetail(rep, e.currentTarget)}
                          >
                            <span className="community-row__bar community-row__bar--reviewed" aria-hidden="true" />
                            <span className="community-row__body">
                              <strong className="community-row__title">{rep.title}</strong>
                              <span className="community-row__meta">
                                <span>{rep.scam_type}</span>
                                <span aria-hidden="true">·</span>
                                <span>{rep.platform}</span>
                                <span aria-hidden="true">·</span>
                                <span>{rep.district}</span>
                              </span>
                            </span>
                            <span className="community-status community-status--reviewed">reviewed</span>
                            <ArrowRight className="community-row__chevron" size={16} aria-hidden="true" />
                          </button>
                        ))}
                      </div>
                    )}

                    <div className="community-empty-state__actions">
                      {isAuthenticated ? (
                        <button type="button" className="community-hero__secondary" onClick={() => setActiveTab('mine')}>
                          View my reports <ArrowRight size={14} aria-hidden="true" />
                        </button>
                      ) : (
                        <a className="community-hero__secondary" href="/login?next=%2Fcommunity-reports">
                          Sign in to view your reports <ArrowRight size={14} aria-hidden="true" />
                        </a>
                      )}
                      <a className="community-hero__secondary" href="/scam-dna">
                        Inspect Scam DNA <ArrowRight size={14} aria-hidden="true" />
                      </a>
                    </div>
                  </div>
                ) : !isAuthenticated ? (
                  <div className="community-empty-state">
                    <span className="community-empty-state__tag">PRIVATE SUBMISSIONS / AUTH REQUIRED</span>
                    <LockKeyhole size={24} strokeWidth={1.6} aria-hidden="true" />
                    <h2>Sign in to track your reports.</h2>
                    <p>
                      Personal submissions and their moderation statuses are private to the account that submitted them.
                      Sign in to view your session reports or submit a new incident.
                    </p>
                    <div className="community-empty-state__actions">
                      <CyberButton className="action community-cta-primary" href="/login?next=%2Fcommunity-reports">
                        <span>Sign in</span>
                        <ArrowRight size={15} aria-hidden="true" />
                      </CyberButton>
                    </div>
                  </div>
                ) : (
                  <>
                    <div className="community-toolbar">
                      <div className="community-search-row">
                        <Search size={16} aria-hidden="true" />
                        <label className="sr-only" htmlFor="community-search">Search your submitted reports</label>
                        <input
                          id="community-search"
                          value={query}
                          onChange={(event) => setQuery(event.target.value)}
                          placeholder="Search your loaded reports by title, category, platform, or district…"
                        />
                        {query && (
                          <button
                            type="button"
                            className="community-search-clear"
                            onClick={() => setQuery('')}
                            aria-label="Clear search"
                          >
                            <X size={15} aria-hidden="true" />
                          </button>
                        )}
                      </div>

                      <div className="community-filter-grid">
                        <label className="community-filter-select">
                          <span>Category</span>
                          <select value={categoryFilter} onChange={(event) => setCategoryFilter(event.target.value)}>
                            <option value="all">All categories</option>
                            {categoryOptions.map((option) => (
                              <option key={option} value={option}>{option}</option>
                            ))}
                          </select>
                        </label>
                        <label className="community-filter-select">
                          <span>Platform</span>
                          <select value={platformFilter} onChange={(event) => setPlatformFilter(event.target.value)}>
                            <option value="all">All platforms</option>
                            {platformOptions.map((option) => (
                              <option key={option} value={option}>{option}</option>
                            ))}
                          </select>
                        </label>
                        <label className="community-filter-select">
                          <span>Status</span>
                          <select
                            value={statusFilter}
                            onChange={(event) => setStatusFilter(event.target.value as StatusFilter)}
                          >
                            <option value="all">All statuses</option>
                            <option value="pending">Pending</option>
                            <option value="reviewed">Reviewed</option>
                            <option value="rejected">Rejected</option>
                          </select>
                        </label>
                      </div>

                      <div className="community-filter-meta">
                        <span>
                          {loading
                            ? 'LOADING YOUR REPORTS…'
                            : `${visibleReports.length} OF ${reports.length} SHOWN · CLIENT-SIDE FILTER ON YOUR REPORTS ONLY`}
                        </span>
                        {hasActiveFilters && (
                          <button type="button" className="community-filter-reset" onClick={clearFilters}>
                            Clear filters
                          </button>
                        )}
                      </div>
                    </div>

                    {loading ? (
                      <div className="community-loading" role="status" aria-label="Loading your reports">
                        <div className="community-skeleton-row" />
                        <div className="community-skeleton-row" />
                        <div className="community-skeleton-row" />
                      </div>
                    ) : loadError ? (
                      <div className="community-feedback community-feedback--error" role="alert">
                        <ShieldAlert size={17} aria-hidden="true" />
                        <p>{loadError}</p>
                      </div>
                    ) : visibleReports.length === 0 ? (
                      <div className="community-empty-state">
                        <span className="community-empty-state__tag">
                          {reports.length ? 'FILTER RESULT / 0 MATCHES' : 'MY REPORTS / EMPTY'}
                        </span>
                        <ShieldAlert size={22} strokeWidth={1.6} aria-hidden="true" />
                        <h2>{reports.length ? 'No reports match these filters.' : 'You have not submitted a report yet.'}</h2>
                        <p>
                          {reports.length
                            ? 'Broaden your keyword or clear the active category, platform, or status filters.'
                            : 'Use the submission panel to report a suspicious incident. New submissions appear here as pending review.'}
                        </p>
                        {reports.length > 0 && hasActiveFilters && (
                          <button type="button" className="community-filter-reset" onClick={clearFilters}>
                            Reset all filters
                          </button>
                        )}
                      </div>
                    ) : (
                      <div className="community-list" role="list" aria-label="My submitted reports">
                        {visibleReports.map((report) => (
                          <button
                            type="button"
                            role="listitem"
                            key={report.id}
                            className={`community-row${highlightedId === report.id ? ' is-highlighted' : ''}`}
                            onClick={(event) => openReportDetail(report, event.currentTarget)}
                          >
                            <span className={`community-row__bar community-row__bar--${report.status}`} aria-hidden="true" />
                            <span className="community-row__body">
                              <strong className="community-row__title">{report.title}</strong>
                              <span className="community-row__meta">
                                <span>{report.scam_type}</span>
                                <span aria-hidden="true">·</span>
                                <span>{report.platform}</span>
                                <span aria-hidden="true">·</span>
                                <span>{report.district}</span>
                                <span aria-hidden="true">·</span>
                                <code>{report.created_at}</code>
                              </span>
                            </span>
                            <span className={`community-status community-status--${report.status}`}>{report.status}</span>
                            <ArrowRight className="community-row__chevron" size={16} aria-hidden="true" />
                          </button>
                        ))}
                      </div>
                    )}
                  </>
                )}
              </div>
            </section>

            {/* Right: Report Submission Panel */}
            <aside className="community-submit-panel" id="submit-report" ref={submitPanelRef} aria-labelledby="submit-report-heading">
              <div className="community-submit-panel__head">
                <span id="submit-report-heading">Submit a report</span>
                <span>Pending review</span>
              </div>

              {isAuthenticated ? (
                <form className="community-form" ref={formRef} onSubmit={handleSubmit} noValidate>
                  <p className="community-form__safety">
                    <ShieldAlert size={16} aria-hidden="true" />
                    <span>
                      Do not include victim phone numbers, passwords, OTPs, PINs, or unverified accusations against named people.
                    </span>
                  </p>

                  <div className="community-field">
                    <div className="community-field__row">
                      <label htmlFor="report-title">Short title</label>
                      <span className="community-field__counter">{title.length}/160</span>
                    </div>
                    <div className={`community-input-shell${fieldErrors.title ? ' is-invalid' : ''}`}>
                      <input
                        id="report-title"
                        name="title"
                        maxLength={160}
                        value={title}
                        onChange={(event) => {
                          setTitle(event.target.value)
                          if (fieldErrors.title) setFieldErrors((prev) => ({ ...prev, title: undefined }))
                        }}
                        placeholder="e.g. Impersonated courier SMS asking for fee"
                        disabled={submitting}
                        aria-invalid={Boolean(fieldErrors.title)}
                        aria-describedby={fieldErrors.title ? 'err-title' : undefined}
                        required
                      />
                      <span className="community-input-track" aria-hidden="true" />
                    </div>
                    {fieldErrors.title && <p className="community-field__error" id="err-title" role="alert">{fieldErrors.title}</p>}
                  </div>

                  <div className="community-form__grid">
                    <div className="community-field">
                      <label htmlFor="report-scam_type">Scam category</label>
                      <div className={`community-input-shell${fieldErrors.scam_type ? ' is-invalid' : ''}`}>
                        <select
                          id="report-scam_type"
                          name="scam_type"
                          value={scamType}
                          onChange={(event) => {
                            setScamType(event.target.value)
                            if (fieldErrors.scam_type) setFieldErrors((prev) => ({ ...prev, scam_type: undefined }))
                          }}
                          disabled={submitting}
                          aria-invalid={Boolean(fieldErrors.scam_type)}
                          required
                        >
                          <option value="">Choose category</option>
                          {SCAM_CATEGORIES.map((category) => (
                            <option key={category} value={category}>{category}</option>
                          ))}
                        </select>
                        <span className="community-input-track" aria-hidden="true" />
                      </div>
                      {fieldErrors.scam_type && <p className="community-field__error" role="alert">{fieldErrors.scam_type}</p>}
                    </div>

                    <div className="community-field">
                      <label htmlFor="report-platform">Platform</label>
                      <div className={`community-input-shell${fieldErrors.platform ? ' is-invalid' : ''}`}>
                        <select
                          id="report-platform"
                          name="platform"
                          value={platform}
                          onChange={(event) => {
                            setPlatform(event.target.value)
                            if (fieldErrors.platform) setFieldErrors((prev) => ({ ...prev, platform: undefined }))
                          }}
                          disabled={submitting}
                          aria-invalid={Boolean(fieldErrors.platform)}
                          required
                        >
                          <option value="">Choose platform</option>
                          {PLATFORMS.map((item) => (
                            <option key={item} value={item}>{item}</option>
                          ))}
                        </select>
                        <span className="community-input-track" aria-hidden="true" />
                      </div>
                      {fieldErrors.platform && <p className="community-field__error" role="alert">{fieldErrors.platform}</p>}
                    </div>
                  </div>

                  <div className="community-field">
                    <label htmlFor="report-district">District </label>
                    <div className={`community-input-shell${fieldErrors.district ? ' is-invalid' : ''}`}>
                      <input
                        id="report-district"
                        name="district"
                        maxLength={100}
                        value={district}
                        onChange={(event) => {
                          setDistrict(event.target.value)
                          if (fieldErrors.district) setFieldErrors((prev) => ({ ...prev, district: undefined }))
                        }}
                        placeholder="e.g. Kathmandu, Pokhara / Kaski"
                        disabled={submitting}
                        aria-invalid={Boolean(fieldErrors.district)}
                        required
                      />
                      <span className="community-input-track" aria-hidden="true" />
                    </div>
                    {fieldErrors.district && <p className="community-field__error" role="alert">{fieldErrors.district}</p>}
                  </div>

                  <div className="community-field">
                    <div className="community-field__row">
                      <label htmlFor="report-description">Incident description</label>
                      <span className="community-field__counter">{description.trim().length}/3000</span>
                    </div>
                    <div className={`community-input-shell${fieldErrors.description ? ' is-invalid' : ''}`}>
                      <textarea
                        id="report-description"
                        name="description"
                        maxLength={3000}
                        rows={5}
                        value={description}
                        onChange={(event) => {
                          setDescription(event.target.value)
                          if (fieldErrors.description) setFieldErrors((prev) => ({ ...prev, description: undefined }))
                        }}
                        placeholder="Describe the tactics, message flow, or payment request without sharing private personal data."
                        disabled={submitting}
                        aria-invalid={Boolean(fieldErrors.description)}
                        required
                      />
                      <span className="community-input-track" aria-hidden="true" />
                    </div>
                    {fieldErrors.description && <p className="community-field__error" role="alert">{fieldErrors.description}</p>}
                  </div>

                  {(submitSuccess || submitError) && (
                    <div
                      ref={feedbackRef}
                      className={`community-feedback ${submitError ? 'community-feedback--error' : 'community-feedback--success'}`}
                      role={submitError ? 'alert' : 'status'}
                    >
                      {submitError ? <ShieldAlert size={16} aria-hidden="true" /> : <Check size={16} aria-hidden="true" />}
                      <div>
                        <p>{submitError || submitSuccess?.message}</p>
                        {submitSuccess && !submitError && <small>Ref: {submitSuccess.reportId} · Status: pending</small>}
                      </div>
                    </div>
                  )}

                  <CyberButton className="action community-submit-btn" type="submit" disabled={submitting}>
                    <span>{submitting ? 'Submitting report…' : 'Submit for review'}</span>
                    <ArrowRight size={16} aria-hidden="true" />
                  </CyberButton>

                  <div className="community-form__grid">
                    <div className="community-field">
                      <label htmlFor="report-date">Incident date (optional)</label>
                      <div className="community-input-shell">
                        <input id="report-date" type="date" value={incidentDate} onChange={(e) => setIncidentDate(e.target.value)} disabled={submitting} />
                        <span className="community-input-track" aria-hidden="true" />
                      </div>
                    </div>
                    <div className="community-field">
                      <label htmlFor="report-phone">Suspicious phone (optional)</label>
                      <div className="community-input-shell">
                        <input id="report-phone" value={suspiciousPhone} onChange={(e) => setSuspiciousPhone(e.target.value)} placeholder="+97798…" disabled={submitting} />
                        <span className="community-input-track" aria-hidden="true" />
                      </div>
                    </div>
                  </div>

                  <div className="community-form__grid">
                    <div className="community-field">
                      <label htmlFor="report-url">Suspicious URL / domain</label>
                      <div className="community-input-shell">
                        <input id="report-url" value={suspiciousUrl} onChange={(e) => setSuspiciousUrl(e.target.value)} placeholder="https://…" disabled={submitting} />
                        <span className="community-input-track" aria-hidden="true" />
                      </div>
                    </div>
                    <div className="community-field">
                      <label htmlFor="report-payment">Payment ID / email</label>
                      <div className="community-input-shell">
                        <input id="report-payment" value={suspiciousPaymentId} onChange={(e) => setSuspiciousPaymentId(e.target.value)} placeholder="wallet: / handle" disabled={submitting} />
                        <span className="community-input-track" aria-hidden="true" />
                      </div>
                    </div>
                  </div>

                  <div className="community-field">
                    <label htmlFor="report-evidence">Screenshot evidence (up to 4 images, private)</label>
                    <div className="community-input-shell" style={{ padding: '0.45rem 0.65rem' }}>
                      <input
                        id="report-evidence"
                        type="file"
                        accept="image/png,image/jpeg,image/webp,image/gif"
                        multiple
                        disabled={submitting}
                        onChange={(e) => setEvidenceFiles(Array.from(e.target.files ?? []).slice(0, 4))}
                      />
                    </div>
                    {evidenceFiles.length > 0 && (
                      <small style={{ color: 'var(--community-muted)', fontSize: '0.7rem' }}>
                        {evidenceFiles.length} file(s) selected: {evidenceFiles.map((f) => f.name).join(', ')}
                      </small>
                    )}
                  </div>

                  <p className="community-form__evidence-note">
                    Uploaded images are validated by magic bytes (max 5 MB each), renamed to random UUIDs, and stored privately — never publicly exposed.
                    Reports are persisted in Supabase PostgreSQL as <code>pending</code> until reviewed.
                  </p>
                </form>
              ) : (
                <div className="community-auth-gate">
                  <LockKeyhole size={26} strokeWidth={1.6} aria-hidden="true" />
                  <h2>Sign in required</h2>
                  <p>
                    Submitting a scam report requires an authenticated session so your submissions stay tied to your account and remain private while pending review.
                  </p>
                  <ul className="community-auth-points">
                    <li><i aria-hidden="true" /> New reports start as pending review</li>
                    <li><i aria-hidden="true" /> Private to your signed-in account</li>
                    <li><i aria-hidden="true" /> Returned directly to this form after login</li>
                  </ul>
                  <CyberButton className="action community-submit-btn" href="/login?next=%2Fcommunity-reports%23submit-report">
                    <span>Sign in to submit</span>
                    <ArrowRight size={16} aria-hidden="true" />
                  </CyberButton>
                </div>
              )}
            </aside>
          </div>

          {/* Detail Modal */}
          {selected && (
            <div
              className="community-dialog-backdrop"
              ref={dialogBackdropRef}
              role="presentation"
              onMouseDown={(event) => {
                if (event.target === event.currentTarget) closeDialog()
              }}
            >
              <section
                className="community-dialog"
                ref={dialogPanelRef}
                role="dialog"
                aria-modal="true"
                aria-labelledby="community-detail-title"
              >
                <div className="community-dialog__top">
                  <span className="community-dialog__id">REPORT REF / {selected.id}</span>
                  <button type="button" className="community-dialog__close" onClick={closeDialog} aria-label="Close report details">
                    <X size={16} aria-hidden="true" />
                  </button>
                </div>

                <div className="community-dialog__status-row">
                  <span className={`community-status community-status--${selected.status}`}>{selected.status}</span>
                </div>

                <h2 id="community-detail-title">{selected.title}</h2>
                <p className="community-dialog__description">{selected.description}</p>

                <dl className="community-dialog__grid">
                  <div>
                    <dt>Scam category</dt>
                    <dd>{selected.scam_type}</dd>
                  </div>
                  <div>
                    <dt>Platform</dt>
                    <dd>{selected.platform}</dd>
                  </div>
                  <div>
                    <dt>District</dt>
                    <dd>{selected.district}</dd>
                  </div>
                  <div>
                    <dt>Submitted</dt>
                    <dd>{selected.created_at}</dd>
                  </div>
                </dl>

                {selected.status !== 'reviewed' && (
                  <p className="community-dialog__privacy">
                    This report is private to your signed-in account while its moderation status is <strong>{selected.status}</strong>. It is not displayed as public intelligence.
                  </p>
                )}

                <div className="community-dialog__actions">
                  <button
                    type="button"
                    className="community-dialog__assistant-btn"
                    onClick={() => {
                      const category = selected.scam_type
                      closeDialog()
                      openDigitalSafetyAssistant(
                        `What steps should someone in Nepal take after encountering a ${category.toLowerCase()} scam, and how can they report it officially?`,
                      )
                    }}
                  >
                    <MessageSquare size={15} aria-hidden="true" />
                    Ask assistant about next steps
                  </button>
                  <button type="button" className="community-refresh" onClick={closeDialog}>
                    Close
                  </button>
                </div>
              </section>
            </div>
          )}
        </div>
      </main>
      <footer className="site-footer">
        <a className="footer-brand" href="/">CYBERCHINO <span>NEPAL</span></a>
        <span>CYBERSECURITY / DIGITAL SAFETY</span>
        <a className="footer-top" href="/#top">BACK TO TOP ↑</a>
      </footer>
    </>
  )
}
