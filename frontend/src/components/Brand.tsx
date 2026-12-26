import officialLogo from '../styles/logo.png'

export function Brand() {
  return (
    <a className="brand" href="#home" aria-label="CYBERCHINO home">
      <span className="brand-mark" aria-hidden="true">
        <img src={officialLogo} alt="" style={{ width: '100%', height: '100%', objectFit: 'contain', display: 'block' }} />
      </span>
      <span className="brand-name">
        CYBERCHINO
      </span>
    </a>
  )
}
