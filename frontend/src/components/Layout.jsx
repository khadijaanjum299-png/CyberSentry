import React, { useState } from 'react'
import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  FileText,
  LayoutDashboard,
  Menu,
  ShieldCheck,
  X,
} from 'lucide-react'

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'monitoring', label: 'Live Monitoring', icon: Activity },
  { id: 'alerts', label: 'Threat Alerts', icon: AlertTriangle },
  { id: 'investigation', label: 'AI Investigation', icon: BrainCircuit },
  { id: 'reports', label: 'Reports', icon: FileText },
]

export default function Layout({
  activePage,
  onNavigate,
  monitorStatus,
  healthInfo,
  children,
}) {
  const [mobileOpen, setMobileOpen] = useState(false)
  const isMonitoring = Boolean(monitorStatus?.enabled)

  const renderNav = () => (
    <nav className="flex-1 space-y-1.5 px-3 py-4">
      {NAV_ITEMS.map((item) => {
        const Icon = item.icon
        const active = activePage === item.id
        return (
          <button
            key={item.id}
            onClick={() => {
              onNavigate(item.id)
              setMobileOpen(false)
            }}
            className={`flex w-full items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium transition-all duration-150 ${
              active
                ? 'bg-gradient-to-r from-cyan-500/20 to-blue-600/20 text-cyan-300 border border-cyan-500/40 shadow-glow'
                : 'text-slate-400 hover:bg-[#111B33] hover:text-slate-100 border border-transparent'
            }`}
          >
            <Icon className={`h-4 w-4 ${active ? 'text-cyan-400' : 'text-slate-400'}`} />
            <span>{item.label}</span>
          </button>
        )
      })}
    </nav>
  )

  return (
    <div className="flex min-h-screen bg-[#050914] text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 flex-col border-r border-[#1E2D4A] bg-[#080E1D] lg:flex">
        <div className="flex items-center gap-3 border-b border-[#1E2D4A] px-5 py-5">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 shadow-glow">
            <ShieldCheck className="h-6 w-6 text-white" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-tight text-white">CyberSentry</h1>
            <p className="text-[11px] font-medium uppercase tracking-widest text-cyan-400">
              AI SOC Analyst
            </p>
          </div>
        </div>

        {renderNav()}

        <div className="border-t border-[#1E2D4A] p-4 text-xs text-slate-400 space-y-2">
          <div className="flex items-center justify-between">
            <span>Monitor Worker</span>
            <span
              className={`inline-flex items-center gap-1.5 font-semibold ${
                isMonitoring ? 'text-emerald-400' : 'text-slate-400'
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  isMonitoring ? 'bg-emerald-400 animate-pulse' : 'bg-slate-500'
                }`}
              />
              {isMonitoring ? 'Active' : 'Paused'}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span>AI Engine</span>
            <span className="font-medium text-cyan-300">
              {healthInfo?.ai_mode === 'openai' ? 'OpenAI API' : 'Offline Rules'}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span>Storage</span>
            <span className="font-medium text-slate-300">
              {healthInfo?.database?.mode === 'mongodb' ? 'MongoDB' : 'Mongo Fallback'}
            </span>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileOpen(false)} />
          <aside className="relative z-10 flex w-64 flex-col border-r border-[#1E2D4A] bg-[#080E1D]">
            <div className="flex items-center justify-between border-b border-[#1E2D4A] px-5 py-4">
              <div className="flex items-center gap-2.5">
                <ShieldCheck className="h-6 w-6 text-cyan-400" />
                <span className="text-lg font-bold text-white">CyberSentry</span>
              </div>
              <button onClick={() => setMobileOpen(false)} className="text-slate-400 hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>
            {renderNav()}
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="sticky top-0 z-30 flex items-center justify-between border-b border-[#1E2D4A] bg-[#080E1D]/90 px-4 py-3.5 backdrop-blur-md sm:px-6">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileOpen(true)}
              className="rounded-lg border border-[#1E2D4A] bg-[#0B1222] p-2 text-slate-300 lg:hidden"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div>
              <h2 className="text-base font-semibold text-white capitalize">
                {NAV_ITEMS.find((n) => n.id === activePage)?.label || 'Dashboard'}
              </h2>
              <p className="text-xs text-slate-400">
                Automated Threat Detection, AI Investigation &amp; Incident Reporting
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div className="hidden sm:flex items-center gap-2 rounded-full border border-[#1E2D4A] bg-[#0B1222] px-3 py-1.5 text-xs">
              <span
                className={`h-2 w-2 rounded-full ${
                  isMonitoring ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'
                }`}
              />
              <span className="text-slate-300">
                {isMonitoring
                  ? `Auto-Monitoring (${monitorStatus?.interval_seconds || 15}s)`
                  : 'Monitoring Paused'}
              </span>
            </div>
            <div className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300">
              Human-in-the-Loop Safe Mode
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 animate-fade-in">{children}</main>
      </div>
    </div>
  )
}
