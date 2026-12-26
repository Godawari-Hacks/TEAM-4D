// From Uiverse.io by joe-watson-sbf - https://uiverse.io/joe-watson-sbf/swift-husky-44
// MIT License, Copyright (c) joe-watson-sbf (Joseph Watzson)

import type { AnchorHTMLAttributes, ButtonHTMLAttributes, ReactNode } from 'react'
import './CyberButton.css'

type ButtonElementProps = Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'children'> & {
  children: ReactNode
  href?: undefined
}

type LinkElementProps = Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'children' | 'href'> & {
  children: ReactNode
  href: string
}

export type CyberButtonProps = ButtonElementProps | LinkElementProps

function classes(className?: string) {
  return ['cyber-button', className].filter(Boolean).join(' ')
}

export function CyberButton(props: CyberButtonProps) {
  const { children, className, ...elementProps } = props
  const buttonContent = <span className="cyber-button__content">{children}</span>

  if ('href' in props && props.href !== undefined) {
    return <a {...elementProps as AnchorHTMLAttributes<HTMLAnchorElement>} className={classes(className)} href={props.href}>{buttonContent}</a>
  }

  const buttonProps = elementProps as ButtonHTMLAttributes<HTMLButtonElement>
  return <button {...buttonProps} className={classes(className)} type={buttonProps.type ?? 'button'}>{buttonContent}</button>
}
