import type { ReactNode } from 'react'
import { ArrowUpRight } from 'lucide-react'

interface SectionHeadingProps {
  id: string
  kicker: string
  title: ReactNode
  description: string
  status: string
}

export function SectionHeading({ id, kicker, title, description, status }: SectionHeadingProps) {
  return (
    <div className="section-heading section-reveal">
      <p className="eyebrow">{kicker}</p>
      <h2 id={id}>{title}</h2>
      <p className="section-description">{description}</p>
      <span className="section-status"><span className="status-mark" />{status}</span>
      <a className="section-anchor" href="#service-status" aria-label="View live API service status">
        SERVICE STATUS <ArrowUpRight size={14} aria-hidden="true" />
      </a>
    </div>
  )
}
