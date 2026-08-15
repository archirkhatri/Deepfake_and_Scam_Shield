"use client";

import { useState, useEffect } from 'react';
import { Search, Filter, Download, ShieldCheck, AlertTriangle, ShieldAlert, FileText, Link as LinkIcon, Image as ImageIcon } from 'lucide-react';

type ScanRecord = {
  id: number;
  payload_type: string;
  payload_content: string;
  risk_score: number;
  risk_category: string;
  timestamp: string;
};

export default function HistoryPage() {
  const [history, setHistory] = useState<ScanRecord[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    // In a real app, we would fetch from backend here.
    // For now, let's use some dummy data to simulate a populated history table.
    const dummyData: ScanRecord[] = [
      { id: 1, payload_type: 'url', payload_content: 'http://secure-banking-update.com', risk_score: 85, risk_category: 'High Risk', timestamp: '2026-08-08T10:15:00Z' },
      { id: 2, payload_type: 'text', payload_content: 'Urgent: Your account is locked. Click here.', risk_score: 92, risk_category: 'High Risk', timestamp: '2026-08-08T09:30:00Z' },
      { id: 3, payload_type: 'audio', payload_content: 'voice_message_145.wav', risk_score: 45, risk_category: 'Suspicious', timestamp: '2026-08-07T16:20:00Z' },
      { id: 4, payload_type: 'image', payload_content: 'invoice_attachment.pdf', risk_score: 12, risk_category: 'Safe', timestamp: '2026-08-07T11:05:00Z' },
      { id: 5, payload_type: 'url', payload_content: 'https://google.com', risk_score: 0, risk_category: 'Safe', timestamp: '2026-08-06T14:50:00Z' },
    ];
    setHistory(dummyData);
    setLoading(false);
  }, []);

  const getIcon = (type: string) => {
    switch(type) {
      case 'url': return <LinkIcon className="w-4 h-4 text-text-secondary" />;
      case 'image': return <ImageIcon className="w-4 h-4 text-text-secondary" />;
      default: return <FileText className="w-4 h-4 text-text-secondary" />;
    }
  };

  const getStatusIcon = (category: string) => {
    switch(category) {
      case 'Safe': return <ShieldCheck className="w-5 h-5 text-safe" />;
      case 'Suspicious': return <AlertTriangle className="w-5 h-5 text-suspicious" />;
      case 'High Risk': return <ShieldAlert className="w-5 h-5 text-danger" />;
      default: return null;
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex justify-between items-end">
        <div>
          <h1 className="text-3xl font-bold mb-2 text-white">Scan History</h1>
          <p className="text-text-secondary">Comprehensive logs of all ingested payloads and analysis results.</p>
        </div>
        <button className="flex items-center gap-2 bg-cyber-card border border-cyber-border px-4 py-2 rounded-lg text-text-primary hover:text-white hover:border-cyber-blue transition-all">
          <Download className="w-4 h-4" /> Export CSV
        </button>
      </header>

      {/* Controls */}
      <div className="flex gap-4 mb-6">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-text-secondary w-5 h-5" />
          <input 
            type="text" 
            placeholder="Search payload content, report ID, or timestamp..." 
            className="w-full bg-cyber-dark border border-cyber-border rounded-lg pl-10 pr-4 py-2.5 text-white focus:outline-none focus:border-cyber-blue"
          />
        </div>
        <button className="flex items-center gap-2 bg-cyber-dark border border-cyber-border px-4 py-2.5 rounded-lg text-text-primary hover:text-white transition-all">
          <Filter className="w-4 h-4" /> Filter
        </button>
      </div>

      {/* Data Table */}
      <div className="glass-card rounded-xl border border-cyber-border overflow-hidden">
        <table className="w-full text-left">
          <thead className="bg-cyber-dark border-b border-cyber-border">
            <tr>
              <th className="px-6 py-4 text-text-secondary font-medium text-sm">Payload Type</th>
              <th className="px-6 py-4 text-text-secondary font-medium text-sm">Content Snippet</th>
              <th className="px-6 py-4 text-text-secondary font-medium text-sm">Risk Score</th>
              <th className="px-6 py-4 text-text-secondary font-medium text-sm">Status</th>
              <th className="px-6 py-4 text-text-secondary font-medium text-sm">Timestamp</th>
              <th className="px-6 py-4 text-text-secondary font-medium text-sm text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-cyber-border">
            {history.map((record) => (
              <tr key={record.id} className="hover:bg-cyber-dark/50 transition-colors">
                <td className="px-6 py-4">
                  <div className="flex items-center gap-2">
                    {getIcon(record.payload_type)}
                    <span className="capitalize">{record.payload_type}</span>
                  </div>
                </td>
                <td className="px-6 py-4 text-white max-w-xs truncate">
                  {record.payload_content}
                </td>
                <td className="px-6 py-4">
                  <span className="font-mono text-white">{record.risk_score}/100</span>
                </td>
                <td className="px-6 py-4">
                  <div className="flex items-center gap-2">
                    {getStatusIcon(record.risk_category)}
                    <span className={`text-sm ${
                      record.risk_category === 'Safe' ? 'text-safe' : 
                      record.risk_category === 'Suspicious' ? 'text-suspicious' : 'text-danger'
                    }`}>{record.risk_category}</span>
                  </div>
                </td>
                <td className="px-6 py-4 text-text-secondary text-sm">
                  {new Date(record.timestamp).toLocaleString()}
                </td>
                <td className="px-6 py-4 text-right">
                  <button className="text-cyber-blue hover:text-white text-sm font-medium transition-colors">
                    View Report
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
