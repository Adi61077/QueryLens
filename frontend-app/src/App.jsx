import { useState, useEffect } from 'react';
import { useLocation }        from 'react-router-dom';
import Login           from './pages/Login';
import Dashboard       from './pages/Dashboard';
import SqlAnalyzer     from './pages/SqlAnalyzer';
import SecurityScanner from './pages/SecurityScanner';
import DatabasePage    from './pages/DatabasePage';
import QueryHistory    from './pages/QueryHistory';
import Reports         from './pages/Reports';
import Settings        from './pages/Settings';
import Investigation   from './pages/Investigation';
import ResetPassword   from './pages/ResetPassword';
import Layout          from './components/Layout';
import './App.css';

export default function App() {
  const location = useLocation();
  const [userEmail, setUserEmail] = useState(() => localStorage.getItem('ql_email') || null);
  const [page,      setPage]      = useState('dashboard');
  const [demoMode,  setDemoMode]  = useState(() => localStorage.getItem('ql_demo') === 'true');

  // ── /reset-password is a public route — render it before the auth check ──
  if (location.pathname === '/reset-password') {
    return <ResetPassword />;
  }

  // Keep localStorage in sync with demoMode state
  const handleDemoModeChange = (val) => {
    setDemoMode(val);
    localStorage.setItem('ql_demo', String(val));
  };

  const handleLogout = () => {
    localStorage.removeItem('ql_token');
    localStorage.removeItem('ql_email');
    setUserEmail(null);
    setPage('dashboard');
  };

  if (!userEmail) {
    return <Login onLogin={(email) => { setUserEmail(email); localStorage.setItem('ql_email', email); }} />;
  }

  const renderPage = () => {
    switch (page) {
      case 'dashboard':    return <Dashboard onNavigate={setPage} />;
      case 'investigation':return <Investigation demoMode={demoMode} />;
      case 'analyzer':     return <SqlAnalyzer />;
      case 'scanner':      return <SecurityScanner />;
      case 'database':     return <DatabasePage />;
      case 'history':      return <QueryHistory />;
      case 'reports':      return <Reports />;
      case 'settings':     return <Settings demoMode={demoMode} onDemoModeChange={handleDemoModeChange} />;
      default:             return <Dashboard onNavigate={setPage} />;
    }
  };

  return (
    <Layout
      activePage={page}
      onNavigate={setPage}
      onLogout={handleLogout}
      userEmail={userEmail}
      demoMode={demoMode}
    >
      {renderPage()}
    </Layout>
  );
}
