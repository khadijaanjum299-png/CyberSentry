import React from 'react'

export default function StatCard({ title, value, subtitle, icon: Icon, accent = 'cyan' }) {
  const accents = {
    cyan: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/25',
    blue: 'text-blue-400 bg-blue-500/10 border-blue-500/25',
    red: 'text-red-400 bg-red-500/10 border-red-500/25',
    amber: 'text-amber-400 bg-amber-500/10 border-amber-500/25',
  }

  return (
    <div className="rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5 transition-all duration-200 hover:border-cyan-500/40 hover:shadow-glow">
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
          <p className="mt-2 text-3xl font-bold tracking-tight text-white">{value}</p>
          {subtitle && <p className="mt-1.5 text-xs text-slate-400">{subtitle}</p>}
        </div>
        {Icon && (
          <div className={`rounded-lg border p-2.5 ${accents[accent] || accents.cyan}`}>
            <Icon className="h-5 w-5" />
          </div>
        )}
      </div>
    </div>
  )
}
