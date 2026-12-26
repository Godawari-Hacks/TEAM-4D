export function openDigitalSafetyAssistant(prompt?: string) {
  window.dispatchEvent(new CustomEvent('cyberchino:open-assistant', { detail: { prompt } }))
}
