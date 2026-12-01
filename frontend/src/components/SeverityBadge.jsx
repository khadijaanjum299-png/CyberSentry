import React from 'react'

const STYLES = {
  Critical: 'bg-red-500/15 text-red-400 border-red-500/40',
  High: 'bg-orange-500/15 text-orange-400 border-orange-500/40',
  Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  Low: 'bg-sky-500/15 text-sky-400 border-sky-500/40',
}

export default function SeverityBadge({ severity }) {
  const cls = STYLES[severity] || 'bg-slate-700/40 text-slate-300 border-slate-600'
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold tracking-wide ${cls}`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          severity === 'Critical'
            ? 'bg-red-400 animate-pulse'
            : severity === 'High'
            ? 'bg-orange-400'
            : severity === 'Medium'
            ? 'bg-amber-300'
            : 'bg-sky-400'
        }`}
      />
      {severity || 'Unknown'}
    </span>
  )
}
