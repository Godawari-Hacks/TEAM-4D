import { ShieldCheck } from 'lucide-react'

export function Brand() {
  return (
    <a className="brand" href="#home" aria-label="Cyberchino Nepal home">
      <span className="brand-mark" aria-hidden="true">
        <ShieldCheck size={21} strokeWidth={1.8} />
      </span>
      <span className="brand-name">
        CYBERCHINO <span>NEPAL</span>
      </span>
    </a>
  )
}
