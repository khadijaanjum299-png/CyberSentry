import React, { useCallback, useEffect, useState } from 'react'
import { FileDown, FilePlus2, FileText, RefreshCw } from 'lucide-react'
import { api } from '../api/client'
import SeverityBadge from '../components/SeverityBadge'

export default function ReportsPage() {
  const [reports, setReports] = useState([])
  const [incidents, setIncidents] = useState([])
  const [selectedIncident, setSelectedIncident] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  const loadData = useCallback(async () => {
    try {
      setError(null)
      const [rptRes, incRes] = await Promise.all([
        api.getReports({ limit: 100 }),
        api.getIncidents({ limit: 100 }),
      ])
      setReports(rptRes.items || [])
      const incItems = incRes.items || []
      setIncidents(incItems)
      if (!selectedIncident && incItems.length) {
        setSelectedIncident(incItems[0].incident_id)
      }
    } catch (err) {
      setError(err.message)
    }
  }, [selectedIncident])

  useEffect(() => {
    loadData()
  }, [loadData])

  const handleGenerate = async () => {
    if (!selectedIncident) return
    setBusy(true)
    setError(null)
    try {
      await api.generateReport(selectedIncident)
      await loadData()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const handleDownload = async (report) => {
    try {
      await api.downloadReportPdf(report.report_id, report.file_name)
    } catch (err) {
      setError(err.message)
    }
  }

  return (
    <div className="space-y-6">
      {/* Generate On-Demand Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5">
        <div>
          <h3 className="text-sm font-semibold text-white">Incident PDF Reports</h3>
          <p className="text-xs text-slate-400">
            Reports are automatically created with ReportLab whenever incidents are investigated, or
            generated on demand below.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={selectedIncident}
            onChange={(e) => setSelectedIncident(e.target.value)}
            className="rounded-lg border border-[#1E2D4A] bg-[#050914] px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none max-w-xs"
          >
            {incidents.length ? (
              incidents.map((inc) => (
                <option key={inc.incident_id} value={inc.incident_id}>
                  {inc.incident_id} — {inc.severity} ({inc.source_ip})
                </option>
              ))
            ) : (
              <option value="">No incidents available</option>
            )}
          </select>
          <button
            onClick={handleGenerate}
            disabled={busy || !selectedIncident}
            className="inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:from-cyan-500 hover:to-blue-500 disabled:opacity-50 transition"
          >
            <FilePlus2 className="h-3.5 w-3.5" />
            Generate PDF Report
          </button>
          <button
            onClick={loadData}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#1E2D4A] bg-[#111B33] px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 transition"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}

      {/* Reports Table */}
      <div className="rounded-xl border border-[#1E2D4A] bg-[#0B1222] p-5">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1E2D4A] text-[11px] uppercase tracking-wider text-slate-400">
                <th className="py-3 pr-4">Report ID</th>
                <th className="py-3 pr-4">Incident ID</th>
                <th className="py-3 pr-4">Title</th>
                <th className="py-3 pr-4">Severity</th>
                <th className="py-3 pr-4">Source IP</th>
                <th className="py-3 pr-4">Generated At</th>
                <th className="py-3 pr-4">Size</th>
                <th className="py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2D4A]/60">
              {reports.length ? (
                reports.map((rpt) => (
                  <tr key={rpt.report_id} className="hover:bg-[#111B33]/60 transition">
                    <td className="py-3 pr-4 font-mono text-cyan-400">
                      {rpt.report_id}
                      {rpt.is_demo && (
                        <span className="ml-1.5 rounded bg-purple-500/20 px-1.5 py-0.5 text-[10px] text-purple-300">
                          DEMO
                        </span>
                      )}
                    </td>
                    <td className="py-3 pr-4 font-mono text-slate-300">{rpt.incident_id}</td>
                    <td className="py-3 pr-4 text-white max-w-xs truncate" title={rpt.title}>
                      {rpt.title}
                    </td>
                    <td className="py-3 pr-4">
                      <SeverityBadge severity={rpt.severity} />
                    </td>
                    <td className="py-3 pr-4 font-mono text-slate-300">{rpt.source_ip}</td>
                    <td className="py-3 pr-4 text-slate-400 whitespace-nowrap">
                      {new Date(rpt.generated_at).toLocaleString()}
                    </td>
                    <td className="py-3 pr-4 text-slate-400">
                      {(rpt.file_size_bytes / 1024).toFixed(1)} KB
                    </td>
                    <td className="py-3 text-right">
                      <button
                        onClick={() => handleDownload(rpt)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20 transition"
                      >
                        <FileDown className="h-3.5 w-3.5" />
                        Download PDF
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8} className="py-12 text-center text-slate-500">
                    <FileText className="mx-auto h-8 w-8 text-slate-600 mb-2" />
                    No PDF incident reports generated yet.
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
