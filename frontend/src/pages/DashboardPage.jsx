import React, { useCallback, useEffect, useState } from 'react'
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  Database,
  FlaskConical,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { api } from '../api/client'
import SeverityBadge from '../components/SeverityBadge'
import StatCard from '../components/StatCard'

const SEVERITY_COLORS = {
  Critical: '#EF4444',
  High: '#F97316',
  Medium: '#F59E0B',
  Low: '#06B6D4',
}

export default function DashboardPage({
  onOpenInvestigation,
  onNavigate,
  onRefreshSystem,
}) {
  const [stats, setStats] = useState(null)
  const [loading, setLoading] = useState(true)
  const [busyAction, setBusyAction] = useState(false)
  const [banner, setBanner] = useState(null)
  const [error, setError] = useState(null)

  const loadStats = useCallback(async () => {
    try {
      setError(null)
      const data = await api.getDashboardStats()
      setStats(data)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadStats()
    const id = setInterval(loadStats, 12000)
    return () => clearInterval(id)
  }, [loadStats])

  const handleInjectDemo = async () => {
    setBusyAction(true)
    setBanner(null)
    try {
      const res = await api.injectDemoData('brute_force_and_tamper')
      setBanner(
        `Sample demo scenario processed: ${res.events_inserted} demo events ingested, ${res.incidents_created} incidents created & AI-investigated.`
      )
      await loadStats()
      onRefreshSystem?.()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyAction(false)
    }
  }

  const handleClearDemo = async () => {
    setBusyAction(true)
    setBanner(null)
    try {
      const res = await api.clearDemoData()
      setBanner(
        `Cleared ${res.deleted_events} demo events, ${res.deleted_incidents} demo incidents, and ${res.deleted_reports} demo reports.`
      )
      await loadStats()
      onRefreshSystem?.()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyAction(false)
    }
  }

  const summary = stats?.summary || {
    total_events: 0,
    live_events: 0,
    demo_events: 0,
    threats_detected: 0,
    critical_incidents: 0,
    pending_human_review: 0,
    reports_generated: 0,
  }

  return (
    <div className="space-y-6">
      {/* Top Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#1E2D4A] bg-[#0B1222] px-5 py-4">
        <div>
          <h3 className="text-sm font-semibold text-white">SOC Operations Overview</h3>
          <p className="text-xs text-slate-400">
            Real-time metrics queried directly from MongoDB collections ({summary.live_events} live
            events, {summary.demo_events} labeled demo events)
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={loadStats}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#1E2D4A] bg-[#111B33] px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50 transition"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            onClick={handleInjectDemo}
            disabled={busyAction}
            className="inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:from-cyan-500 hover:to-blue-500 disabled:opacity-50 transition"
          >
            <FlaskConical className="h-3.5 w-3.5" />
            Load Sample Demo Attack
          </button>
          {summary.demo_events > 0 && (
            <button
              onClick={handleClearDemo}
              disabled={busyAction}
              className="inline-flex items-center gap-1.5 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs font-medium text-red-300 hover:bg-red-500/20 disabled:opacity-50 transition"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear Demo Data
            </button>
          )}
        </div>
      </div>

      {banner && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-4 py-3 text-xs text-cyan-200">
          {banner}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          Backend error: {error}
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          title="Total Events Collected"
          value={summary.total_events}
          subtitle={`${summary.live_events} live · ${summary.demo_events} demo`}
          icon={Database}
          accent="cyan"
        />
        <StatCard
          title="Threats Detected"
          value={summary.threats_detected}
          subtitle={`${summary.pending_human_review} awaiting human approval`}
          icon={AlertTriangle}
          accent="amber"
        />
        <StatCard
          title="Critical Incidents"
          value={summary.critical_incidents}
          subtitle="High-impact or defense-evasion alerts"
          icon={AlertOctagon}
          accent="red"
        />
        <StatCard
          title="PDF Reports Generated"
          value={summary.reports_generated}
          subtitle="Auto-generated via ReportLab"
          icon={ShieldAlert}
          accent="blue"
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        {/* Timeline Chart */}
        <div className="xl:col-span-2 rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h4 className="text-sm font-semibold text-white">Event &amp; Alert Activity Timeline</h4>
              <p className="text-xs text-slate-400">Events ingested vs. auth failures &amp; incidents</p>
            </div>
            <Activity className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="h-64">
            {stats?.timeline?.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={stats.timeline}>
                  <defs>
                    <linearGradient id="evGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#06B6D4" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#06B6D4" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="failGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#EF4444" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#EF4444" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E2D4A" />
                  <XAxis dataKey="label" stroke="#64748B" fontSize={11} />
                  <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0B1222',
                      borderColor: '#1E2D4A',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="events"
                    name="Total Events"
                    stroke="#06B6D4"
                    fill="url(#evGrad)"
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="failures"
                    name="Failed Auth"
                    stroke="#EF4444"
                    fill="url(#failGrad)"
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full flex-col items-center justify-center text-center text-xs text-slate-500">
                <p>No timeline events recorded yet.</p>
                <p className="mt-1">Upload a sample log file or click &quot;Load Sample Demo Attack&quot; above.</p>
              </div>
            )}
          </div>
        </div>

        {/* Severity Distribution Bar Chart */}
        <div className="rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5">
          <div className="mb-4">
            <h4 className="text-sm font-semibold text-white">Incidents by Severity</h4>
            <p className="text-xs text-slate-400">Automated classification breakdown</p>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats?.severity_distribution || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E2D4A" />
                <XAxis dataKey="name" stroke="#64748B" fontSize={11} />
                <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B1222',
                    borderColor: '#1E2D4A',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="count" name="Incidents" radius={[6, 6, 0, 0]}>
                  {(stats?.severity_distribution || []).map((entry) => (
                    <Cell
                      key={entry.name}
                      fill={SEVERITY_COLORS[entry.name] || '#38BDF8'}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Bottom Row: Recent Incidents + Top Source IPs */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="xl:col-span-2 rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5">
          <div className="mb-4 flex items-center justify-between">
            <h4 className="text-sm font-semibold text-white">Recent Threat Incidents</h4>
            <button
              onClick={() => onNavigate('alerts')}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              View All Alerts &rarr;
            </button>
          </div>
          {stats?.recent_incidents?.length ? (
            <div className="space-y-3">
              {stats.recent_incidents.map((inc) => (
                <div
                  key={inc.incident_id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#1E2D4A] bg-[#0E172B] px-4 py-3 hover:border-cyan-500/40 transition"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-cyan-400">{inc.incident_id}</span>
                      <SeverityBadge severity={inc.severity} />
                      {inc.is_demo && (
                        <span className="rounded bg-purple-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-purple-300">
                          DEMO
                        </span>
                      )}
                    </div>
                    <p className="mt-1 truncate text-sm font-medium text-white">{inc.title}</p>
                    <p className="text-xs text-slate-400">
                      Source IP: <span className="text-slate-200">{inc.source_ip}</span> · User:{' '}
                      <span className="text-slate-200">{inc.username}</span>
                    </p>
                  </div>
                  <button
                    onClick={() => onOpenInvestigation(inc.incident_id)}
                    className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 transition"
                  >
                    AI Analysis
                  </button>
                </div>
              ))}
            </div>
          ) : (
            <p className="py-8 text-center text-xs text-slate-500">
              No incidents detected yet. Automated monitor runs in the background, or upload logs on Live Monitoring.
            </p>
          )}
        </div>

        <div className="rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5">
          <h4 className="mb-4 text-sm font-semibold text-white">Top Flagged Source IPs</h4>
          {stats?.top_source_ips?.length ? (
            <div className="space-y-3">
              {stats.top_source_ips.map((item) => (
                <div
                  key={item.ip}
                  className="flex items-center justify-between rounded-lg border border-[#1E2D4A] bg-[#0E172B] px-3.5 py-2.5"
                >
                  <span className="font-mono text-xs text-cyan-300">{item.ip}</span>
                  <span className="rounded-full bg-blue-500/15 px-2.5 py-0.5 text-xs font-semibold text-blue-300">
                    {item.events} events
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <p className="py-8 text-center text-xs text-slate-500">No flagged external IPs yet.</p>
          )}
        </div>
      </div>
    </div>
  )
}
