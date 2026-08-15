"use client";

import { Activity, ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react';
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, BarChart, Bar } from 'recharts';

const threatData = [
  { name: 'Mon', attacks: 12, safe: 45 },
  { name: 'Tue', attacks: 19, safe: 52 },
  { name: 'Wed', attacks: 15, safe: 48 },
  { name: 'Thu', attacks: 22, safe: 61 },
  { name: 'Fri', attacks: 30, safe: 55 },
  { name: 'Sat', attacks: 45, safe: 30 },
  { name: 'Sun', attacks: 18, safe: 41 },
];

const categoryData = [
  { name: 'Phishing URLs', count: 42 },
  { name: 'Voice Deepfakes', count: 18 },
  { name: 'Invoice Scams', count: 25 },
  { name: 'Malware PDFs', count: 12 },
];

export default function DashboardPage() {
  return (
    <div className="space-y-8">
      <header>
        <h1 className="text-3xl font-bold mb-2 text-white">Security Overview</h1>
        <p className="text-text-secondary">Real-time threat telemetry and system health.</p>
      </header>

      {/* Metrics Row */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
        <div className="glass-card p-6 rounded-xl border-l-4 border-l-cyber-blue flex flex-col">
          <div className="flex justify-between items-start mb-4">
            <span className="text-text-secondary font-medium">System Health</span>
            <Activity className="w-5 h-5 text-cyber-blue" />
          </div>
          <span className="text-4xl font-bold text-white cyber-glow-text">98%</span>
          <span className="text-sm text-safe mt-2">Optimal</span>
        </div>
        <div className="glass-card p-6 rounded-xl border-l-4 border-l-safe flex flex-col">
          <div className="flex justify-between items-start mb-4">
            <span className="text-text-secondary font-medium">Safe Scans</span>
            <ShieldCheck className="w-5 h-5 text-safe" />
          </div>
          <span className="text-4xl font-bold text-white">1,245</span>
          <span className="text-sm text-text-secondary mt-2">Past 7 days</span>
        </div>
        <div className="glass-card p-6 rounded-xl border-l-4 border-l-suspicious flex flex-col">
          <div className="flex justify-between items-start mb-4">
            <span className="text-text-secondary font-medium">Suspicious</span>
            <AlertTriangle className="w-5 h-5 text-suspicious" />
          </div>
          <span className="text-4xl font-bold text-white">84</span>
          <span className="text-sm text-text-secondary mt-2">Requires review</span>
        </div>
        <div className="glass-card p-6 rounded-xl border-l-4 border-l-danger flex flex-col">
          <div className="flex justify-between items-start mb-4">
            <span className="text-text-secondary font-medium">Critical Threats</span>
            <ShieldAlert className="w-5 h-5 text-danger" />
          </div>
          <span className="text-4xl font-bold text-white">23</span>
          <span className="text-sm text-danger mt-2">+15% from last week</span>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-card p-6 rounded-xl lg:col-span-2">
          <h3 className="text-lg font-semibold text-white mb-6">Threat Volume (7 Days)</h3>
          <div className="h-[300px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={threatData} margin={{ top: 10, right: 30, left: 0, bottom: 0 }}>
                <defs>
                  <linearGradient id="colorAttacks" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.3}/>
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                  </linearGradient>
                  <linearGradient id="colorSafe" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#00f0ff" stopOpacity={0.3}/>
                    <stop offset="95%" stopColor="#00f0ff" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#94a3b8" />
                <YAxis stroke="#94a3b8" />
                <Tooltip 
                  contentStyle={{ backgroundColor: '#0a1120', borderColor: '#1e293b', color: '#e2e8f0' }}
                  itemStyle={{ color: '#e2e8f0' }}
                />
                <Area type="monotone" dataKey="attacks" stroke="#ef4444" fillOpacity={1} fill="url(#colorAttacks)" />
                <Area type="monotone" dataKey="safe" stroke="#00f0ff" fillOpacity={1} fill="url(#colorSafe)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="glass-card p-6 rounded-xl">
          <h3 className="text-lg font-semibold text-white mb-6">Threat Categories</h3>
          <div className="h-[300px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={categoryData} layout="vertical" margin={{ top: 5, right: 30, left: 20, bottom: 5 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={true} vertical={false} />
                <XAxis type="number" stroke="#94a3b8" />
                <YAxis dataKey="name" type="category" stroke="#94a3b8" width={100} />
                <Tooltip 
                  contentStyle={{ backgroundColor: '#0a1120', borderColor: '#1e293b' }}
                  cursor={{ fill: 'rgba(30, 41, 59, 0.5)' }}
                />
                <Bar dataKey="count" fill="#f59e0b" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
}
