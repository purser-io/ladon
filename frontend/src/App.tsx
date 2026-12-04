import { Routes, Route, Navigate } from 'react-router-dom'
import { ThemeProvider } from './contexts/ThemeContext'
import { BrandingProvider } from './contexts/BrandingContext'
import { AuthProvider, useAuth } from './contexts/AuthContext'
import { ToastProvider } from './contexts/ToastContext'
import { LoadingProvider } from './contexts/LoadingContext'
import { MetricsProvider } from './contexts/MetricsContext'
import Layout from './components/Layout'
import Dashboard from './pages/Dashboard'
import Repositories from './pages/Repositories'
import RepositoryDetails from './pages/RepositoryDetails'
import Models from './pages/Models'
import Apt from './pages/Apt'
import AptRepository from './pages/AptRepository'
import Settings from './pages/Settings'
import Login from './pages/Login'
import { ErrorBoundary } from './components/ErrorBoundary'

function AppContent() {
  const { isAuthenticated } = useAuth()

  if (!isAuthenticated) {
    return <Login />
  }

  return (
    <MetricsProvider>
      <Layout>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/repositories" element={<Repositories />} />
          <Route path="/repositories/:type/:namespace/:repoName" element={<RepositoryDetails />} />
          <Route path="/models" element={<Models />} />
          <Route path="/models/:namespace/:repoName" element={<RepositoryDetails fixedType="model" />} />
          <Route path="/apt" element={<Apt />} />
          <Route path="/apt/:name" element={<AptRepository />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/" />} />
        </Routes>
      </Layout>
    </MetricsProvider>
  )
}

function App() {
  return (
    <BrandingProvider>
    <AuthProvider>
      <ThemeProvider>
        <ToastProvider>
          <LoadingProvider>
            <ErrorBoundary>
              <AppContent />
            </ErrorBoundary>
          </LoadingProvider>
        </ToastProvider>
      </ThemeProvider>
    </AuthProvider>
    </BrandingProvider>
  )
}

export default App
