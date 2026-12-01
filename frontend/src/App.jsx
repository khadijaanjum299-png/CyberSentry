import React, { useCallback, useEffect, useState } from 'react'
import { api } from './api/client'
import Layout from './components/Layout'
import DashboardPage from './pages/DashboardPage'
import LiveMonitoringPage from './pages/LiveMonitoringPage'
import ThreatAlertsPage from './pages/ThreatAlertsPage'
import AIInvestigationPage from './pages/AIInvestigationPage'
import ReportsPage from './pages/ReportsPage'

export default function App() {
  const [activePage, setActivePage] = useState('dashboard')
  const [selectedIncidentId, setSelectedIncidentId] = useState(null)
  const [monitorStatus, setMonitorStatus] = useState(null)
  const [healthInfo, setHealthInfo] = useState(null)

  const refreshSystemStatus = useCallback(async () => {
    try {
      const [health, mon] = await Promise.all([
        api.getHealth(),
        api.getMonitoringStatus(),
      ])
      setHealthInfo(health)
      setMonitorStatus(mon)
    } catch {
      // Errors are surfaced cleanly within individual pages
    }
  }, [])

  useEffect(() => {
    refreshSystemStatus()
    const timer = setInterval(refreshSystemStatus, 10000)
    return () => clearInterval(timer)
  }, [refreshSystemStatus])

  const handleOpenInvestigation = (incidentId) => {
    setSelectedIncidentId(incidentId)
    setActivePage('investigation')
  }

  return (
    <Layout
      activePage={activePage}
      onNavigate={setActivePage}
      monitorStatus={monitorStatus}
      healthInfo={healthInfo}
    >
      {activePage === 'dashboard' && (
        <DashboardPage
          onOpenInvestigation={handleOpenInvestigation}
          onNavigate={setActivePage}
          onRefreshSystem={refreshSystemStatus}
        />
      )}
      {activePage === 'monitoring' && (
        <LiveMonitoringPage
          monitorStatus={monitorStatus}
          onRefreshSystem={refreshSystemStatus}
        />
      )}
      {activePage === 'alerts' && (
        <ThreatAlertsPage onOpenInvestigation={handleOpenInvestigation} />
      )}
      {activePage === 'investigation' && (
        <AIInvestigationPage
          selectedIncidentId={selectedIncidentId}
          onSelectIncident={setSelectedIncidentId}
        />
      )}
      {activePage === 'reports' && <ReportsPage />}
    </Layout>
  )
}
