import React, { useCallback, useEffect, useRef, useState } from 'react'
import {
  Play,
  RefreshCw,
  Search,
  Settings2,
  Square,
  UploadCloud,
} from 'lucide-react'
import { api } from '../api/client'

export default function LiveMonitoringPage({ monitorStatus, onRefreshSystem }) {
  const [events, setEvents] = useState([])
  const [total, setTotal] = useState(0)
  const [search, setSearch] = useState('')
  const [outcomeFilter, setOutcomeFilter] = useState('')
  const [intervalSec, setIntervalSec] = useState(monitorStatus?.interval_seconds || 15)
  const [winChannel, setWinChannel] = useState(monitorStatus?.windows_channel || 'Security')
  const [sourceMode, setSourceMode] = useState(monitorStatus?.source_mode || 'auto')
  const [busy, setBusy] = useState(false)
  const [feedback, setFeedback] = useState(null)
  const [error, setError] = useState(null)
  const fileInputRef = useRef(null)

  useEffect(() => {
    if (monitorStatus) {
      setIntervalSec(monitorStatus.interval_seconds)
      setWinChannel(monitorStatus.windows_channel)
      setSourceMode(monitorStatus.source_mode)
    }
  }, [monitorStatus])

  const fetchEvents = useCallback(async () => {
    try {
      setError(null)
      const data = await api.getEvents({
        limit: 100,
        search,
        outcome: outcomeFilter,
      })
      setEvents(data.items || [])
      setTotal(data.total || 0)
    } catch (err) {
      setError(err.message)
    }
  }, [search, outcomeFilter])

  useEffect(() => {
    fetchEvents()
    const timer = setInterval(fetchEvents, 8000)
    return () => clearInterval(timer)
  }, [fetchEvents])

  const handleToggleMonitor = async () => {
    setBusy(true)
    setError(null)
    try {
      if (monitorStatus?.enabled) {
        await api.stopMonitoring()
        setFeedback('Automated monitoring paused.')
      } else {
        await api.startMonitoring()
        setFeedback('Automated monitoring started.')
      }
      await onRefreshSystem?.()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const handleRunOnce = async () => {
    setBusy(true)
    setError(null)
    try {
      const res = await api.runMonitoringOnce()
      const c = res.cycle_result || {}
      setFeedback(
        `Scan cycle complete: ${c.events_inserted ?? 0} new events collected, ${c.incidents_created ?? 0} incidents created.`
      )
      await Promise.all([fetchEvents(), onRefreshSystem?.()])
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const handleSaveConfig = async (e) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api.updateMonitoringConfig({
        interval_seconds: Number(intervalSec),
        source_mode: sourceMode,
        windows_channel: winChannel,
      })
      setFeedback('Monitoring configuration updated.')
      await onRefreshSystem?.()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const handleFileUpload = async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    setBusy(true)
    setError(null)
    try {
      const res = await api.uploadLogFile(file, false)
      setFeedback(
        `Uploaded '${res.filename}': ${res.events_inserted} new events ingested (${res.duplicates_skipped} duplicates skipped), ${res.incidents_created} incidents created & ${res.reports_generated} PDF reports generated.`
      )
      await Promise.all([fetchEvents(), onRefreshSystem?.()])
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
      if (fileInputRef.current) fileInputRef.current.value = ''
    }
  }

  const outcomeClass = (outcome) => {
    if (outcome === 'failure') return 'bg-red-500/15 text-red-400 border-red-500/30'
    if (outcome === 'warning') return 'bg-amber-500/15 text-amber-300 border-amber-500/30'
    if (outcome === 'success') return 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
    return 'bg-slate-700/40 text-slate-300 border-slate-600'
  }

  return (
    <div className="space-y-6">
      {/* Control & Upload Grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Background Worker Controls */}
        <div className="rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-white">Automated Collector Controls</h3>
              <p className="text-xs text-slate-400">
                Platform: {monitorStatus?.os_platform || 'Detecting...'} · Cycles completed:{' '}
                {monitorStatus?.total_cycles ?? 0}
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={handleToggleMonitor}
                disabled={busy}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                  monitorStatus?.enabled
                    ? 'border border-amber-500/40 bg-amber-500/15 text-amber-300 hover:bg-amber-500/25'
                    : 'bg-emerald-600 text-white hover:bg-emerald-500'
                }`}
              >
                {monitorStatus?.enabled ? (
                  <>
                    <Square className="h-3.5 w-3.5" /> Pause
                  </>
                ) : (
                  <>
                    <Play className="h-3.5 w-3.5" /> Start
                  </>
                )}
              </button>
              <button
                onClick={handleRunOnce}
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-2 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/25 transition"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />
                Scan Now
              </button>
            </div>
          </div>

          <form onSubmit={handleSaveConfig} className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label className="block text-[11px] font-medium text-slate-400 mb-1">
                Interval (sec)
              </label>
              <input
                type="number"
                min={5}
                max={3600}
                value={intervalSec}
                onChange={(e) => setIntervalSec(e.target.value)}
                className="w-full rounded-lg border border-[#1E2D4A] bg-[#050914] px-3 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-400 mb-1">
                Source Mode
              </label>
              <select
                value={sourceMode}
                onChange={(e) => setSourceMode(e.target.value)}
                className="w-full rounded-lg border border-[#1E2D4A] bg-[#050914] px-3 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
              >
                <option value="auto">Auto (OS Detect)</option>
                <option value="windows">Windows Event Log</option>
                <option value="linux">Linux Auth Log</option>
                <option value="file">Watched File</option>
                <option value="none">Upload Only</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-400 mb-1">
                Windows Channel
              </label>
              <select
                value={winChannel}
                onChange={(e) => setWinChannel(e.target.value)}
                className="w-full rounded-lg border border-[#1E2D4A] bg-[#050914] px-3 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
              >
                <option value="Security">Security</option>
                <option value="Application">Application</option>
                <option value="System">System</option>
              </select>
            </div>
            <div className="sm:col-span-3 flex items-center justify-between pt-1">
              <span className="text-[11px] text-slate-400 truncate max-w-md">
                {monitorStatus?.last_error ? (
                  <span className="text-amber-300">Note: {monitorStatus.last_error}</span>
                ) : (
                  `Last run: ${
                    monitorStatus?.last_run_at
                      ? new Date(monitorStatus.last_run_at).toLocaleString()
                      : 'Pending'
                  }`
                )}
              </span>
              <button
                type="submit"
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 transition"
              >
                <Settings2 className="h-3.5 w-3.5" /> Save Settings
              </button>
            </div>
          </form>
        </div>

        {/* Sample Log Upload */}
        <div className="rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5 flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-semibold text-white">Upload Security Log File</h3>
            <p className="mt-1 text-xs text-slate-400">
              Supports validated <code className="text-cyan-300">.json</code>,{' '}
              <code className="text-cyan-300">.csv</code>, <code className="text-cyan-300">.log</code>, and{' '}
              <code className="text-cyan-300">.txt</code> files (Windows exports or Linux{' '}
              <code>auth.log</code>). Automatically runs detection, AI investigation, and PDF
              generation.
            </p>
          </div>
          <label className="mt-4 flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-[#1E2D4A] bg-[#070C18] px-4 py-6 text-center hover:border-cyan-500/60 transition">
            <UploadCloud className="h-8 w-8 text-cyan-400 mb-2" />
            <span className="text-xs font-semibold text-slate-200">
              Click to select a log file (max 5 MB)
            </span>
            <span className="mt-1 text-[11px] text-slate-500">
              Try files in the project&apos;s sample_logs/ directory
            </span>
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,.csv,.log,.txt"
              onChange={handleFileUpload}
              className="hidden"
            />
          </label>
        </div>
      </div>

      {feedback && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-4 py-3 text-xs text-cyan-200">
          {feedback}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}

      {/* Events Table */}
      <div className="rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white">Collected Security Events ({total})</h3>
            <p className="text-xs text-slate-400">Auto-refreshes every 8 seconds</p>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative">
              <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                type="text"
                placeholder="Search IP, user, host, message..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="rounded-lg border border-[#1E2D4A] bg-[#050914] pl-8 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <select
              value={outcomeFilter}
              onChange={(e) => setOutcomeFilter(e.target.value)}
              className="rounded-lg border border-[#1E2D4A] bg-[#050914] px-3 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
            >
              <option value="">All Outcomes</option>
              <option value="failure">Failure</option>
              <option value="warning">Warning</option>
              <option value="success">Success</option>
              <option value="info">Info</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1E2D4A] text-[11px] uppercase tracking-wider text-slate-400">
                <th className="py-3 pr-4">Timestamp</th>
                <th className="py-3 pr-4">Event ID</th>
                <th className="py-3 pr-4">Source / Channel</th>
                <th className="py-3 pr-4">Host</th>
                <th className="py-3 pr-4">User</th>
                <th className="py-3 pr-4">Source IP</th>
                <th className="py-3 pr-4">Outcome</th>
                <th className="py-3">Message</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2D4A]/60">
              {events.length ? (
                events.map((ev) => (
                  <tr key={ev.event_uid} className="hover:bg-[#111B33]/60 transition">
                    <td className="py-2.5 pr-4 whitespace-nowrap font-mono text-slate-300">
                      {new Date(ev.timestamp).toLocaleString()}
                    </td>
                    <td className="py-2.5 pr-4 font-mono font-semibold text-cyan-300">
                      {ev.event_id}
                    </td>
                    <td className="py-2.5 pr-4 text-slate-300">
                      {ev.channel}
                      {ev.is_demo && (
                        <span className="ml-1.5 rounded bg-purple-500/20 px-1.5 py-0.5 text-[10px] text-purple-300">
                          DEMO
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 pr-4 text-slate-300">{ev.host}</td>
                    <td className="py-2.5 pr-4 text-slate-200">{ev.username}</td>
                    <td className="py-2.5 pr-4 font-mono text-slate-200">{ev.source_ip}</td>
                    <td className="py-2.5 pr-4">
                      <span
                        className={`inline-block rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${outcomeClass(
                          ev.outcome
                        )}`}
                      >
                        {ev.outcome}
                      </span>
                    </td>
                    <td className="py-2.5 max-w-md truncate text-slate-400" title={ev.message}>
                      {ev.message}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-slate-500">
                    No security events match your filter yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
