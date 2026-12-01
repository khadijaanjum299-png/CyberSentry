import React, { useCallback, useEffect, useState } from 'react'
import { BrainCircuit, CheckCircle2, FileDown, RefreshCw, Search, ShieldAlert } from 'lucide-react'
import { api } from '../api/client'
import SeverityBadge from '../components/SeverityBadge'

export default function ThreatAlertsPage({ onOpenInvestigation }) {
  const [incidents, setIncidents] = useState([])
  const [severityFilter, setSeverityFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [search, setSearch] = useState('')
  const [loading, setLoading] = useState(true)
  const [actionBusyId, setActionBusyId] = useState(null)
  const [error, setError] = useState(null)

  const loadIncidents = useCallback(async () => {
    try {
      setError(null)
      const data = await api.getIncidents({
        severity: severityFilter,
        status: statusFilter,
        search,
      })
      setIncidents(data.items || [])
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }, [severityFilter, statusFilter, search])

  useEffect(() => {
    loadIncidents()
  }, [loadIncidents])

  const handleStatusChange = async (incidentId, newStatus) => {
    setActionBusyId(incidentId)
    try {
      await api.updateIncidentStatus(incidentId, {
        status: newStatus,
        analyst_notes: `Updated via SOC Alerts console to '${newStatus}'.`,
      })
      await loadIncidents()
    } catch (err) {
      setError(err.message)
    } finally {
      setActionBusyId(null)
    }
  }

  const handleDownloadPdf = async (inc) => {
    setActionBusyId(inc.incident_id)
    try {
      let reportId = inc.report_id
      if (!reportId) {
        const rec = await api.generateReport(inc.incident_id)
        reportId = rec.report_id
      }
      await api.downloadReportPdf(reportId, `${inc.incident_id}_report.pdf`)
    } catch (err) {
      setError(err.message)
    } finally {
      setActionBusyId(null)
    }
  }

  return (
    <div className="space-y-5">
      {/* Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative">
            <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              placeholder="Search ID, IP, user, title..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="rounded-lg border border-[#1E2D4A] bg-[#050914] pl-8 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded-lg border border-[#1E2D4A] bg-[#050914] px-3 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
          >
            <option value="">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-lg border border-[#1E2D4A] bg-[#050914] px-3 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
          >
            <option value="">All Statuses</option>
            <option value="Investigated - Pending Human Approval">Pending Human Approval</option>
            <option value="Approved for Containment">Approved for Containment</option>
            <option value="Resolved">Resolved</option>
            <option value="False Positive">False Positive</option>
          </select>
        </div>
        <button
          onClick={loadIncidents}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#1E2D4A] bg-[#111B33] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40 transition"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh Alerts
        </button>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}

      {/* Alerts List */}
      <div className="space-y-3">
        {incidents.length ? (
          incidents.map((inc) => (
            <div
              key={inc.incident_id}
              className="rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5 hover:border-cyan-500/40 transition"
            >
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-2 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-cyan-400">
                      {inc.incident_id}
                    </span>
                    <SeverityBadge severity={inc.severity} />
                    <span className="rounded-full border border-[#1E2D4A] bg-[#111B33] px-2.5 py-0.5 text-[11px] text-slate-300">
                      {inc.status}
                    </span>
                    {inc.is_demo && (
                      <span className="rounded bg-purple-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-purple-300">
                        DEMO
                      </span>
                    )}
                  </div>

                  <h4 className="text-base font-semibold text-white">{inc.title}</h4>

                  <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-slate-400">
                    <span>
                      Rule: <strong className="text-slate-200">{inc.rule_name}</strong>
                    </span>
                    <span>
                      Source IP: <code className="text-cyan-300">{inc.source_ip}</code>
                    </span>
                    <span>
                      User: <strong className="text-slate-200">{inc.username}</strong>
                    </span>
                    <span>
                      Host: <strong className="text-slate-200">{inc.host}</strong>
                    </span>
                    <span>
                      Events: <strong className="text-slate-200">{inc.event_count}</strong>
                    </span>
                    <span>Detected: {new Date(inc.detected_at).toLocaleString()}</span>
                  </div>

                  {/* MITRE Tags */}
                  {inc.mitre_techniques?.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {inc.mitre_techniques.map((t) => (
                        <span
                          key={t.id}
                          className="rounded border border-blue-500/30 bg-blue-500/10 px-2 py-0.5 text-[11px] font-medium text-blue-300"
                        >
                          {t.id}: {t.name} ({t.tactic})
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                {/* Actions */}
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    onClick={() => onOpenInvestigation(inc.incident_id)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 px-3 py-2 text-xs font-semibold text-white hover:from-cyan-500 hover:to-blue-500 transition"
                  >
                    <BrainCircuit className="h-3.5 w-3.5" />
                    Inspect AI Analysis
                  </button>

                  <button
                    onClick={() => handleDownloadPdf(inc)}
                    disabled={actionBusyId === inc.incident_id}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-[#1E2D4A] bg-[#111B33] px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 transition"
                  >
                    <FileDown className="h-3.5 w-3.5 text-cyan-400" />
                    PDF
                  </button>

                  <select
                    value={inc.status}
                    disabled={actionBusyId === inc.incident_id}
                    onChange={(e) => handleStatusChange(inc.incident_id, e.target.value)}
                    aria-label="Human analyst decision"
                    className="rounded-lg border border-[#1E2D4A] bg-[#050914] px-2.5 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="Investigated - Pending Human Approval">
                      Pending Human Approval
                    </option>
                    <option value="Approved for Containment">Approve Containment</option>
                    <option value="Resolved">Mark Resolved</option>
                    <option value="False Positive">Mark False Positive</option>
                  </select>
                </div>
              </div>
            </div>
          ))
        ) : (
          <div className="rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-12 text-center">
            <ShieldAlert className="mx-auto h-10 w-10 text-slate-600 mb-3" />
            <p className="text-sm font-medium text-slate-300">No threat alerts detected yet</p>
            <p className="mt-1 text-xs text-slate-500">
              When detection rules trigger on live logs, uploaded files, or demo scenarios,
              classified alerts appear here automatically.
            </p>
          </div>
        )}
      </div>
    </div>
  )
}
