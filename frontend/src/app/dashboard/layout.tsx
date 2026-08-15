import Link from 'next/link';
import { LayoutDashboard, FileScan, History, FileText, Settings, Shield } from 'lucide-react';

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen bg-cyber-dark text-text-primary flex">
      {/* Sidebar */}
      <aside className="w-64 border-r border-cyber-border glass-card flex flex-col hidden md:flex">
        <div className="p-6 flex items-center gap-3 border-b border-cyber-border">
          <Shield className="w-8 h-8 text-cyber-blue cyber-glow-text" />
          <span className="text-xl font-bold tracking-tight">Shield<span className="text-cyber-blue">AI</span></span>
        </div>
        <nav className="flex-1 p-4 space-y-2">
          <Link href="/dashboard" className="flex items-center gap-3 p-3 rounded-lg hover:bg-cyber-card text-text-primary hover:text-cyber-blue transition-colors">
            <LayoutDashboard className="w-5 h-5" /> Dashboard
          </Link>
          <Link href="/dashboard/analyze" className="flex items-center gap-3 p-3 rounded-lg hover:bg-cyber-card text-text-primary hover:text-cyber-blue transition-colors">
            <FileScan className="w-5 h-5" /> Analyze Engine
          </Link>
          <Link href="/dashboard/history" className="flex items-center gap-3 p-3 rounded-lg hover:bg-cyber-card text-text-primary hover:text-cyber-blue transition-colors">
            <History className="w-5 h-5" /> Scan History
          </Link>
          <Link href="/dashboard/reports" className="flex items-center gap-3 p-3 rounded-lg hover:bg-cyber-card text-text-primary hover:text-cyber-blue transition-colors">
            <FileText className="w-5 h-5" /> Enterprise Reports
          </Link>
        </nav>
        <div className="p-4 border-t border-cyber-border">
          <Link href="/dashboard/settings" className="flex items-center gap-3 p-3 rounded-lg hover:bg-cyber-card text-text-secondary transition-colors">
            <Settings className="w-5 h-5" /> Settings
          </Link>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 p-8 overflow-y-auto">
        {children}
      </main>
    </div>
  );
}
