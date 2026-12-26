export const sections = [
  { id: 'home', label: 'Home', path: '/', group: 'HOME' },
  { id: 'scam-dna', label: 'Scam DNA', path: '/scam-dna', group: 'INTELLIGENCE' },
  { id: 'community-reports', label: 'Community', path: '/community-reports', group: 'COMMUNITY' },
  { id: 'resources', label: 'Resources', path: '/resources', group: 'RESOURCES' },
  { id: 'business', label: 'Pricing', path: '/business', group: 'PLANS' },
  { id: 'login', label: 'Login', path: '/login', group: 'ACCOUNT' },
  { id: 'user-dashboard', label: 'User Dashboard', path: '/user-dashboard', group: 'ACCOUNT' },
] as const

export function getActiveSection(pathname: string) {
  return sections.find((section) => section.path === pathname) ?? sections[0]
}
