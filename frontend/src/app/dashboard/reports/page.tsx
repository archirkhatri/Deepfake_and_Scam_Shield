"use client";

import { useState } from 'react';
import { FileText, Download, CheckCircle, Shield } from 'lucide-react';

export default function ReportsPage() {
  const [isGenerating, setIsGenerating] = useState(false);

  const handleGenerateReport = () => {
    setIsGenerating(true);
    setTimeout(() => {
      setIsGenerating(false);
      alert('Enterprise Report generated and downloaded! (Mock)');
    }, 2000);
  };

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      <header>
        <h1 className="text-3xl font-bold mb-2 text-white">Enterprise Reports</h1>
        <p className="text-text-secondary">Generate and download cryptographic incident reports with full AI explainability metadata.</p>
      </header>

      <div className="glass-card p-8 rounded-xl border border-cyber-border">
        <div className="flex items-center gap-4 mb-6">
          <Shield className="w-12 h-12 text-cyber-blue" />
          <div>
            <h2 className="text-2xl font-bold text-white">ShieldAI Comprehensive Report</h2>
            <p className="text-text-secondary">Includes scan history, threat metrics, and mitigation recommendations.</p>
          </div>
        </div>

        <div className="space-y-4 mb-8">
          <div className="flex items-center gap-3">
            <CheckCircle className="w-5 h-5 text-safe" />
            <span className="text-text-primary">Raw Payload Metadata</span>
          </div>
          <div className="flex items-center gap-3">
            <CheckCircle className="w-5 h-5 text-safe" />
            <span className="text-text-primary">Explainable AI Evidence Bulletins</span>
          </div>
          <div className="flex items-center gap-3">
            <CheckCircle className="w-5 h-5 text-safe" />
            <span className="text-text-primary">Confidence Percentages & Trend Analytics</span>
          </div>
          <div className="flex items-center gap-3">
            <CheckCircle className="w-5 h-5 text-safe" />
            <span className="text-text-primary">Cryptographically Signed Report ID</span>
          </div>
        </div>

        <button 
          onClick={handleGenerateReport}
          disabled={isGenerating}
          className={`flex items-center gap-2 px-6 py-3 rounded-lg font-semibold transition-all ${
            isGenerating 
              ? 'bg-cyber-card text-text-secondary cursor-wait' 
              : 'bg-cyber-blue text-cyber-dark hover:bg-opacity-90 cyber-glow'
          }`}
        >
          {isGenerating ? <FileText className="w-5 h-5 animate-pulse" /> : <Download className="w-5 h-5" />}
          {isGenerating ? 'Compiling Report...' : 'Download PDF Report'}
        </button>
      </div>
    </div>
  );
}
