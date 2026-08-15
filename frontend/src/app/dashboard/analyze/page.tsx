"use client";

import { useState } from 'react';
import { UploadCloud, Link as LinkIcon, FileText, Smartphone, Image as ImageIcon, Video, Mic, FileWarning, Search } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';

export default function AnalyzeEnginePage() {
  const [inputType, setInputType] = useState('text');
  const [inputData, setInputData] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState<any>(null);

  const inputTypes = [
    { id: 'text', label: 'Text/SMS', icon: FileText },
    { id: 'url', label: 'URL/Domain', icon: LinkIcon },
    { id: 'image', label: 'Image/Screenshot', icon: ImageIcon },
    { id: 'audio', label: 'Audio/Voice', icon: Mic },
    { id: 'video', label: 'Video', icon: Video },
    { id: 'pdf', label: 'PDF/Document', icon: FileWarning },
    { id: 'qr', label: 'QR Code', icon: Smartphone },
  ];

  const handleScan = async () => {
    if (!inputData) return;
    setIsScanning(true);
    setScanResult(null);

    try {
      const formData = new FormData();
      formData.append('payload_type', inputType);
      formData.append('text_content', inputData);

      const res = await fetch('http://127.0.0.1:8000/api/analyze', {
        method: 'POST',
        body: formData
      });
      const data = await res.json();
      setScanResult(data);
    } catch (err) {
      console.error(err);
    } finally {
      setIsScanning(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      <header>
        <h1 className="text-3xl font-bold mb-2 text-white">Unified Universal Analyze Engine</h1>
        <p className="text-text-secondary">Drag and drop or enter payload to begin AI-powered threat detection.</p>
      </header>

      {/* Input Selection */}
      <div className="flex flex-wrap gap-3">
        {inputTypes.map((type) => {
          const Icon = type.icon;
          return (
            <button
              key={type.id}
              onClick={() => setInputType(type.id)}
              className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-all ${
                inputType === type.id 
                  ? 'bg-cyber-blue text-cyber-dark font-semibold cyber-glow'
                  : 'glass-card text-text-secondary hover:text-white'
              }`}
            >
              <Icon className="w-4 h-4" /> {type.label}
            </button>
          );
        })}
      </div>

      {/* Ingestion Zone */}
      <motion.div 
        layout
        className="glass-card border-2 border-dashed border-cyber-border rounded-xl p-8 flex flex-col items-center justify-center min-h-[300px] text-center relative overflow-hidden"
      >
        <UploadCloud className="w-16 h-16 text-cyber-blue mb-4 opacity-80" />
        <h3 className="text-xl font-bold text-white mb-2">Drag & Drop payload here</h3>
        <p className="text-text-secondary mb-6">or enter data manually below</p>

        {inputType === 'text' || inputType === 'url' ? (
          <textarea 
            value={inputData}
            onChange={(e) => setInputData(e.target.value)}
            placeholder="Paste text, SMS content, or URL..."
            className="w-full max-w-2xl bg-cyber-dark border border-cyber-border rounded-lg p-4 text-white focus:outline-none focus:border-cyber-blue transition-colors resize-none h-32"
          />
        ) : (
          <div className="w-full max-w-2xl bg-cyber-dark border border-cyber-border rounded-lg p-4 text-text-secondary flex items-center justify-center h-32 cursor-pointer hover:border-cyber-blue transition-colors">
            Click to browse files (PDF, Image, Audio, Video)
          </div>
        )}

        <button 
          onClick={handleScan}
          disabled={isScanning || !inputData}
          className={`mt-8 px-8 py-3 rounded-lg flex items-center gap-2 font-bold transition-all ${
            isScanning || !inputData ? 'bg-cyber-border text-text-secondary cursor-not-allowed' : 'bg-cyber-blue text-cyber-dark hover:bg-opacity-90 cyber-glow'
          }`}
        >
          {isScanning ? (
            <motion.div
              animate={{ rotate: 360 }}
              transition={{ repeat: Infinity, duration: 1, ease: "linear" }}
            >
              <Search className="w-5 h-5" />
            </motion.div>
          ) : (
            <Search className="w-5 h-5" />
          )}
          {isScanning ? 'Analyzing Payload...' : 'Initiate Scan'}
        </button>
      </motion.div>

      {/* Explainable AI Result */}
      <AnimatePresence>
        {scanResult && (
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -20 }}
            className={`glass-card p-6 rounded-xl border-l-4 ${
              scanResult.risk_category === 'Safe' ? 'border-l-safe' : 
              scanResult.risk_category === 'Suspicious' ? 'border-l-suspicious' : 'border-l-danger'
            }`}
          >
            <div className="flex flex-col md:flex-row gap-8 items-start">
              <div className="flex flex-col items-center justify-center p-6 bg-cyber-dark rounded-full w-40 h-40 shrink-0 shadow-lg border border-cyber-border relative">
                <span className="text-sm text-text-secondary absolute top-4">Risk Score</span>
                <span className={`text-5xl font-black ${
                  scanResult.risk_category === 'Safe' ? 'text-safe' : 
                  scanResult.risk_category === 'Suspicious' ? 'text-suspicious' : 'text-danger'
                }`}>{scanResult.risk_score}</span>
                <span className="text-xs uppercase tracking-widest mt-1 text-white absolute bottom-6">{scanResult.risk_category}</span>
              </div>
              
              <div className="flex-1">
                <h3 className="text-xl font-bold text-white mb-4">Explainable AI Evidence</h3>
                <ul className="space-y-3">
                  {scanResult.evidence?.map((item: string, i: number) => (
                    <li key={i} className="flex items-start gap-3 bg-cyber-dark p-3 rounded-lg border border-cyber-border">
                      <div className={`w-2 h-2 rounded-full mt-2 shrink-0 ${
                         scanResult.risk_category === 'Safe' ? 'bg-safe' : 'bg-danger'
                      }`} />
                      <span className="text-text-primary">{item}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
