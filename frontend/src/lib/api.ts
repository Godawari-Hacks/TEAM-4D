export interface HealthResponse {
  status: string
  service: string
}

export const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000').replace(/\/$/, '')

export async function getHealth(signal?: AbortSignal): Promise<HealthResponse> {
  const response = await fetch(`${apiBaseUrl}/api/health`, { signal })

  if (!response.ok) {
    throw new Error(`API returned HTTP ${response.status}`)
  }

  return response.json() as Promise<HealthResponse>
}
