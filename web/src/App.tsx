import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import Layout from './components/Layout'
import Login from './pages/Login'
import Secrets from './pages/Secrets'
import ApiKeys from './pages/ApiKeys'
import Sync from './pages/Sync'
import Passwords from './pages/Passwords'
import AuditLog from './pages/AuditLog'
import Wallets from './pages/wallets/Wallets'
import WalletDetail from './pages/wallets/WalletDetail'
import { ToastProvider } from './components/Toast'
import { isAuthed } from './api/client'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 30_000,
    },
  },
})

function RequireAuth({ children }: { children: React.ReactNode }) {
  if (!isAuthed()) return <Navigate to="/login" replace />
  return <>{children}</>
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <BrowserRouter basename="/ui">
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route
              path="/"
              element={
                <RequireAuth>
                  <Layout />
                </RequireAuth>
              }
            >
              <Route index element={<Navigate to="/secrets" replace />} />
              <Route path="secrets" element={<Secrets />} />
              <Route path="secrets/:mount/*" element={<Secrets />} />
              <Route path="passwords" element={<Passwords />} />
              <Route path="wallets" element={<Wallets />} />
              <Route path="wallets/:id" element={<WalletDetail />} />
              <Route path="api-keys" element={<ApiKeys />} />
              <Route path="sync" element={<Sync />} />
              <Route path="audit" element={<AuditLog />} />
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </ToastProvider>
    </QueryClientProvider>
  )
}
