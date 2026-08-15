import Link from 'next/link';
import { Shield, Lock, Eye, Activity } from 'lucide-react';

export default function Home() {
  return (
    <div className="min-h-screen flex flex-col items-center justify-center p-8 text-center relative overflow-hidden">
      {/* Background Particles/Glow */}
      <div className="absolute top-[-10%] left-[-10%] w-[50%] h-[50%] bg-cyber-blue opacity-10 rounded-full blur-[100px] pointer-events-none" />
      <div className="absolute bottom-[-10%] right-[-10%] w-[50%] h-[50%] bg-blue-600 opacity-10 rounded-full blur-[100px] pointer-events-none" />

      <header className="mb-16 z-10 flex flex-col items-center">
        <div className="flex items-center gap-3 mb-6">
          <Shield className="w-12 h-12 text-cyber-blue cyber-glow-text" />
          <h1 className="text-4xl font-bold tracking-tight">Shield<span className="text-cyber-blue cyber-glow-text">AI</span></h1>
        </div>
        <h2 className="text-5xl md:text-7xl font-extrabold mb-6 max-w-4xl leading-tight cyber-glow-text text-white">
          Detect Deepfakes.<br/>Stop Scams. Stay Safe.
        </h2>
        <p className="text-xl text-text-secondary max-w-2xl mb-10">
          The unified, enterprise-grade AI cybersecurity platform that analyzes texts, emails, links, images, and audio to keep you secure.
        </p>
        <div className="flex gap-4">
          <Link href="/dashboard" className="px-8 py-4 bg-cyber-blue text-cyber-dark font-semibold rounded-lg hover:bg-opacity-90 transition-all cyber-glow">
            Launch Analysis Engine
          </Link>
          <Link href="/auth" className="px-8 py-4 bg-transparent border border-cyber-border text-white font-semibold rounded-lg hover:bg-cyber-card transition-all">
            Enterprise Login
          </Link>
        </div>
      </header>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 max-w-5xl z-10">
        <div className="glass-card p-6 rounded-xl flex flex-col items-center text-center">
          <Activity className="w-10 h-10 text-cyber-blue mb-4" />
          <h3 className="text-lg font-semibold text-white mb-2">Real-Time Risk Scoring</h3>
          <p className="text-sm text-text-secondary">Explainable AI gives you human-readable evidence and an exact risk score (0-100).</p>
        </div>
        <div className="glass-card p-6 rounded-xl flex flex-col items-center text-center">
          <Eye className="w-10 h-10 text-cyber-blue mb-4" />
          <h3 className="text-lg font-semibold text-white mb-2">Deepfake Detection</h3>
          <p className="text-sm text-text-secondary">Identify face-swaps, synthetic voices, and manipulated media with state-of-the-art vision models.</p>
        </div>
        <div className="glass-card p-6 rounded-xl flex flex-col items-center text-center">
          <Lock className="w-10 h-10 text-cyber-blue mb-4" />
          <h3 className="text-lg font-semibold text-white mb-2">Universal Ingestion</h3>
          <p className="text-sm text-text-secondary">Drag and drop 12 different input types including PDFs, URLs, audio, and screenshots.</p>
        </div>
      </div>
    </div>
  );
}
