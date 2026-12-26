import { useEffect, useRef, type MouseEvent, type RefObject } from 'react'
import { useGSAP } from '@gsap/react'
import gsap from 'gsap'
import { Moon, Sun } from 'lucide-react'
import { CyberButton } from './CyberButton'

type Theme = 'light' | 'dark'

interface ThemeToggleProps {
  theme: Theme
  onThemeChange: (theme: Theme) => void
  shellRef: RefObject<HTMLElement | null>
}

export function ThemeToggle({ theme, onThemeChange, shellRef }: ThemeToggleProps) {
  const overlayRef = useRef<HTMLElement | null>(null)
  const tweenRef = useRef<gsap.core.Tween | null>(null)
  const { contextSafe } = useGSAP({ scope: shellRef })

  useEffect(() => () => {
    tweenRef.current?.kill()
    overlayRef.current?.remove()
    shellRef.current?.classList.remove('theme-switch-commit')
    tweenRef.current = null
    overlayRef.current = null
  }, [shellRef])

  const switchTheme = contextSafe((event: MouseEvent<HTMLButtonElement>) => {
    if (overlayRef.current) return
    const nextTheme: Theme = theme === 'dark' ? 'light' : 'dark'
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches || !shellRef.current) {
      onThemeChange(nextTheme)
      return
    }

    const buttonBounds = event.currentTarget.getBoundingClientRect()
    const originX = buttonBounds.left + buttonBounds.width / 2
    // The clone is offset by scrollY to line up its full-page content with the viewport.
    const viewportY = buttonBounds.top + buttonBounds.height / 2
    const originY = viewportY + window.scrollY
    const radius = Math.hypot(
      Math.max(originX, window.innerWidth - originX),
      Math.max(viewportY, window.innerHeight - viewportY),
    )
    const overlay = shellRef.current.cloneNode(true) as HTMLElement
    overlay.dataset.theme = nextTheme
    overlay.setAttribute('aria-hidden', 'true')
    overlay.inert = true
    Object.assign(overlay.style, {
      position: 'fixed',
      top: `${-window.scrollY}px`,
      left: '0',
      width: '100%',
      minHeight: '100svh',
      height: 'auto',
      zIndex: '2147483646',
      pointerEvents: 'none',
      overflow: 'clip',
    })
    document.body.appendChild(overlay)
    overlayRef.current = overlay

    tweenRef.current = gsap.fromTo(
      overlay,
      { clipPath: `circle(0px at ${originX}px ${originY}px)` },
      {
        clipPath: `circle(${radius}px at ${originX}px ${originY}px)`,
        duration: 0.68,
        ease: 'power3.inOut',
        onComplete: () => {
          const shell = shellRef.current
          shell?.classList.add('theme-switch-commit')
          if (shell) shell.dataset.theme = nextTheme
          onThemeChange(nextTheme)
          overlay.remove()
          shell?.classList.remove('theme-switch-commit')
          overlayRef.current = null
          tweenRef.current = null
        },
      },
    )
  })

  return (
    <CyberButton
      className="theme-toggle"
      type="button"
      onClick={switchTheme}
      aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
      title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
    >
      <span className="theme-toggle-icon" aria-hidden="true">{theme === 'dark' ? <Sun size={17} /> : <Moon size={17} />}</span>
      <span>{theme === 'dark' ? 'LIGHT' : 'DARK'}</span>
    </CyberButton>
  )
}
