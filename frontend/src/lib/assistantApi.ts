import { apiBaseUrl } from './api'

export interface AssistantMessage {
  role: 'user' | 'assistant'
  content: string
  source?: 'ai' | 'curated'
}

export interface AssistantReply {
  answer: string
  source: 'ai' | 'curated'
  setup_message?: string
}

export async function askSafetyAssistant(messages: AssistantMessage[], signal?: AbortSignal): Promise<AssistantReply> {
  const response = await fetch(`${apiBaseUrl}/api/assistant/chat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ messages: messages.slice(-16).map(({ role, content }) => ({ role, content })) }),
    signal,
  })
  const body = await response.json().catch(() => ({})) as AssistantReply & { detail?: string }
  if (!response.ok) throw new Error(body.detail ?? `Assistant request failed (${response.status}).`)
  return body
}
