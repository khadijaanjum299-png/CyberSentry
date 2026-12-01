import React, { useCallback, useEffect, useState } from 'react'
import {
  BrainCircuit,
  CheckCircle,
  ExternalLink,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import { api } from '../api/client'
import SeverityBadge from '../components/SeverityBadge'

export default function AIInvestigationPage({ selectedIncidentId, onSelectIncident }) {
  const [incidents, setIncidents] = useState([])
  const [activeIncident, setActiveIncident] = useState(null)
  const [reanalyzing, setReanalyzing] = useState(false)
  const [savingStatus, setSavingStatus] = useState(false)
  const [notes, setNotes] = useState('')
  const [error, setError] = useState(null)

  const loadAll = useCallback(async () => {
    try {
      setError(null)
      const data = await api.getIncidents({ limit: 50 })
      const list = data.items || []
      setIncidents(list)

      const targetId = selectedIncidentId || list[0]?.incident_id
      if (targetId) {
        const detail = await api.getIncident(targetId)
        setActiveIncident(detail)
        setNotes(detail.analyst_notes || '')
        if (!selectedIncidentId) onSelectIncident?.(targetId)
      } else {
        setActiveIncident(null)
      }
    } catch (err) {
      setError(err.message)
    }
  }, [selectedIncidentId, onSelectIncident])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  const handleSelect = async (id) => {
    onSelectIncident?.(id)
    try {
      const detail = await api.getIncident(id)
      setActiveIncident(detail)
      setNotes(detail.analyst_notes || '')
    } catch (err) {
      setError(err.message)
    }
  }

  const handleReinvestigate = async () => {
    if (!activeIncident) return
    setReanalyzing(true)
    setError(null)
    try {
      const updated = await api.reinvestigateIncident(activeIncident.incident_id)
      setActiveIncident(updated)
    } catch (err) {
      setError(err.message)
    } finally {
      setReanalyzing(false)
    }
  }

  const handleApproveAction = async (newStatus) => {
    if (!activeIncident) return
    setSavingStatus(true)
    try {
      const updated = await api.updateIncidentStatus(activeIncident.incident_id, {
        status: newStatus,
        analyst_notes: notes,
      })
      setActiveIncident(updated)
      setIncidents((prev) =>
        prev.map((i) => (i.incident_id === updated.incident_id ? updated : i))
      )
    } catch (err) {
      setError(err.message)
    } finally {
      setSavingStatus(false)
    }
  }

  const ai = activeIncident?.ai_investigation

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
      {/* Left Incident Selector */}
      <div className="lg:col-span-4 rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-4 space-y-3 h-fit">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white">Investigated Incidents</h3>
          <span className="text-xs text-slate-400">{incidents.length}</span>
        </div>
        <div className="space-y-2 max-h-[640px] overflow-y-auto pr-1">
          {incidents.length ? (
            incidents.map((inc) => {
              const selected = activeIncident?.incident_id === inc.incident_id
              return (
                <button
                  key={inc.incident_id}
                  onClick={() => handleSelect(inc.incident_id)}
                  className={`w-full text-left rounded-lg border p-3 transition ${
                    selected
                      ? 'border-cyan-500/60 bg-cyan-500/10'
                      : 'border-[#1E2D4A] bg-[#0E172B] hover:border-cyan-500/30'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-cyan-400">{inc.incident_id}</span>
                    <SeverityBadge severity={inc.severity} />
                  </div>
                  <p className="mt-1.5 text-xs font-medium text-white line-clamp-2">{inc.title}</p>
                  <p className="mt-1 text-[11px] text-slate-400">
                    IP: {inc.source_ip} · {inc.ai_investigation?.analysis_source === 'openai' ? 'OpenAI' : 'Offline Rules'}
                  </p>
                </button>
              )
            })
          ) : (
            <p className="py-8 text-center text-xs text-slate-500">No incidents available.</p>
          )}
        </div>
      </div>

      {/* Right Detailed AI Investigation Pane */}
      <div className="lg:col-span-8 space-y-5">
        {error && (
          <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-300">
            {error}
          </div>
        )}

        {activeIncident ? (
          <>
            {/* Header Card */}
            <div className="rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-cyan-400">
                      {activeIncident.incident_id}
                    </span>
                    <SeverityBadge severity={activeIncident.severity} />
                    <span className="rounded-full border border-[#1E2D4A] bg-[#111B33] px-2.5 py-0.5 text-[11px] text-slate-200">
                      {activeIncident.status}
                    </span>
                  </div>
                  <h3 className="mt-2 text-lg font-bold text-white">{activeIncident.title}</h3>
                  <p className="mt-1 text-xs text-slate-400">
                    Certainty:{' '}
                    <span className="text-amber-300 font-medium">
                      {activeIncident.evidence_certainty?.replace('_', ' ')}
                    </span>{' '}
                    · Source IP: <code className="text-cyan-300">{activeIncident.source_ip}</code> ·
                    Target: {activeIncident.username} @ {activeIncident.host}
                  </p>
                </div>

                <button
                  onClick={handleReinvestigate}
                  disabled={reanalyzing}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/25 disabled:opacity-50 transition"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${reanalyzing ? 'animate-spin' : ''}`} />
                  Re-run AI Analysis
                </button>
              </div>
            </div>

            {/* AI Investigation Details */}
            {ai && (
              <div className="rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2D4A] pb-3">
                  <div className="flex items-center gap-2">
                    <BrainCircuit className="h-5 w-5 text-cyan-400" />
                    <h4 className="text-sm font-semibold text-white">AI Threat Investigation</h4>
                  </div>
                  <div className="flex items-center gap-2 text-xs">
                    <span className="inline-flex items-center gap-1 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-cyan-300">
                      <Sparkles className="h-3 w-3" />
                      {ai.analysis_source === 'openai'
                        ? `OpenAI (${ai.model_used})`
                        : `Offline Fallback (${ai.model_used})`}
                    </span>
                    <span className="rounded-full border border-[#1E2D4A] bg-[#111B33] px-2.5 py-0.5 text-slate-300">
                      Confidence: {ai.confidence_level}
                    </span>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-4">
                  <div className="rounded-lg border border-[#1E2D4A] bg-[#0E172B] p-4">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
                      Possible Attack Type
                    </p>
                    <p className="mt-1 text-sm font-semibold text-white">
                      {ai.possible_attack_type}
                    </p>
                  </div>

                  <div className="rounded-lg border border-[#1E2D4A] bg-[#0E172B] p-4">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
                      Why Activity Is Suspicious
                    </p>
                    <p className="mt-1 text-xs leading-relaxed text-slate-200">
                      {ai.why_suspicious}
                    </p>
                  </div>

                  <div className="rounded-lg border border-[#1E2D4A] bg-[#0E172B] p-4">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
                      Threat Assessment
                    </p>
                    <p className="mt-1 text-xs leading-relaxed text-slate-200">
                      {ai.threat_assessment}
                    </p>
                  </div>
                </div>

                {/* MITRE ATT&CK Mapping */}
                {activeIncident.mitre_techniques?.length > 0 && (
                  <div>
                    <p className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                      MITRE ATT&amp;CK Mapping
                    </p>
                    <div className="flex flex-wrap gap-2">
                      {activeIncident.mitre_techniques.map((t) => (
                        <a
                          key={t.id}
                          href={t.url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1.5 rounded-lg border border-blue-500/30 bg-blue-500/10 px-3 py-1.5 text-xs text-blue-300 hover:bg-blue-500/20 transition"
                        >
                          <span className="font-mono font-bold">{t.id}</span>
                          <span>{t.name}</span>
                          <span className="text-slate-400">({t.tactic})</span>
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      ))}
                    </div>
                  </div>
                )}

                {/* Recommended Actions (Human Approval Required) */}
                <div>
                  <div className="mb-2 flex items-center justify-between">
                    <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Recommended Security Actions (Human Approval Required)
                    </p>
                    <span className="text-[11px] text-emerald-400 flex items-center gap-1">
                      <ShieldCheck className="h-3.5 w-3.5" /> No auto-containment executed
                    </span>
                  </div>
                  <div className="space-y-2.5">
                    {(ai.recommended_actions || []).map((act, idx) => (
                      <div
                        key={idx}
                        className="rounded-lg border border-[#1E2D4A] bg-[#0E172B] p-3.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-white">{act.action}</span>
                          <span className="rounded bg-cyan-500/15 px-2 py-0.5 text-[10px] font-semibold text-cyan-300">
                            {act.priority}
                          </span>
                        </div>
                        <p className="mt-1 text-[11px] text-slate-400">{act.rationale}</p>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Human Analyst Decision Box */}
                <div className="rounded-lg border border-[#1E2D4A] bg-[#070C18] p-4 space-y-3">
                  <p className="text-xs font-semibold text-white">SOC Analyst Review &amp; Approval</p>
                  <textarea
                    rows={2}
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="Add analyst verification notes (e.g., confirmed with IT admin, approved firewall block ticket #1042)..."
                    className="w-full rounded-lg border border-[#1E2D4A] bg-[#050914] p-2.5 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                  <div className="flex flex-wrap gap-2">
                    <button
                      onClick={() => handleApproveAction('Approved for Containment')}
                      disabled={savingStatus}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 transition"
                    >
                      <CheckCircle className="h-3.5 w-3.5" /> Approve Containment
                    </button>
                    <button
                      onClick={() => handleApproveAction('Resolved')}
                      disabled={savingStatus}
                      className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20 transition"
                    >
                      Mark Resolved
                    </button>
                    <button
                      onClick={() => handleApproveAction('False Positive')}
                      disabled={savingStatus}
                      className="rounded-lg border border-slate-600 bg-slate-800/60 px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-700 transition"
                    >
                      Mark False Positive
                    </button>
                  </div>
                </div>
              </div>
            )}
          </>
        ) : (
          <div className="rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-12 text-center text-xs text-slate-500">
            Select an incident on the left—or ingest logs—to view automated AI investigation results.
          </div>
        )}
      </div>
    </div>
  )
}
