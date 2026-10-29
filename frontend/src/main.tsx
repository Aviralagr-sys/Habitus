import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'

// After an update the old page's lazy chunks are gone from the server: reload once to pick up the new build.
window.addEventListener('vite:preloadError', (e) => {
  try {
    const last = Number(sessionStorage.getItem('chronos_reloaded_at') || 0)
    if (Date.now() - last < 60_000) return // already tried; let the error show instead of looping
    sessionStorage.setItem('chronos_reloaded_at', String(Date.now()))
  } catch {
    // storage blocked: still reload once per page
  }
  e.preventDefault()
  window.location.reload()
})

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
