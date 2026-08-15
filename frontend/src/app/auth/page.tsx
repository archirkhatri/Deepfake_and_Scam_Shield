"use client";

import { useState } from 'react';
import { Shield, Mail, Lock, Key, ArrowRight } from 'lucide-react';
import Link from 'next/link';

export default function AuthPage() {
  const [authMode, setAuthMode] = useState<'login' | 'register' | 'otp' | 'recovery'>('login');
  const [email, setEmail] = useState('');

  return (
    <div className="min-h-screen flex items-center justify-center p-4 relative overflow-hidden">
      {/* Background Particles/Glow */}
      <div className="absolute top-[20%] left-[20%] w-[40%] h-[40%] bg-cyber-blue opacity-5 rounded-full blur-[120px] pointer-events-none" />
      
      <div className="glass-card p-8 rounded-2xl w-full max-w-md relative z-10 border border-cyber-border">
        <div className="flex flex-col items-center mb-8">
          <Link href="/">
            <Shield className="w-12 h-12 text-cyber-blue cyber-glow-text mb-4 cursor-pointer" />
          </Link>
          <h2 className="text-2xl font-bold text-white">
            {authMode === 'login' ? 'Enterprise Login' : 
             authMode === 'register' ? 'Create Account' : 
             authMode === 'otp' ? '2FA Verification' : 'Password Recovery'}
          </h2>
          <p className="text-text-secondary text-sm text-center mt-2">
            Secure access to ShieldAI Defense Grid.
          </p>
        </div>

        {/* Auth Forms */}
        <div className="space-y-4">
          {(authMode === 'login' || authMode === 'register' || authMode === 'recovery') && (
            <div className="relative">
              <Mail className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-text-secondary" />
              <input 
                type="email" 
                placeholder="Enterprise Email" 
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full bg-cyber-dark border border-cyber-border rounded-lg pl-10 pr-4 py-3 text-white focus:outline-none focus:border-cyber-blue transition-colors"
              />
            </div>
          )}

          {(authMode === 'login' || authMode === 'register') && (
            <div className="relative">
              <Lock className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-text-secondary" />
              <input 
                type="password" 
                placeholder="Password" 
                className="w-full bg-cyber-dark border border-cyber-border rounded-lg pl-10 pr-4 py-3 text-white focus:outline-none focus:border-cyber-blue transition-colors"
              />
            </div>
          )}

          {authMode === 'otp' && (
            <div className="relative">
              <Key className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-text-secondary" />
              <input 
                type="text" 
                placeholder="Enter 6-digit OTP code" 
                maxLength={6}
                className="w-full bg-cyber-dark border border-cyber-border rounded-lg pl-10 pr-4 py-3 text-white focus:outline-none focus:border-cyber-blue transition-colors text-center font-mono tracking-widest text-lg"
              />
            </div>
          )}

          {authMode === 'login' && (
            <div className="flex justify-between items-center text-sm">
              <label className="flex items-center gap-2 text-text-secondary cursor-pointer hover:text-white transition-colors">
                <input type="checkbox" className="rounded border-cyber-border bg-cyber-dark text-cyber-blue focus:ring-cyber-blue focus:ring-offset-cyber-dark" />
                Remember me
              </label>
              <button onClick={() => setAuthMode('recovery')} className="text-cyber-blue hover:text-white transition-colors">
                Forgot Password?
              </button>
            </div>
          )}

          <button 
            className="w-full bg-cyber-blue text-cyber-dark font-bold py-3 rounded-lg flex items-center justify-center gap-2 hover:bg-opacity-90 transition-all cyber-glow mt-6"
            onClick={() => {
              if(authMode === 'login') setAuthMode('otp');
              else if(authMode === 'otp') window.location.href = '/dashboard';
            }}
          >
            {authMode === 'login' ? 'Authenticate' : 
             authMode === 'register' ? 'Sign Up' : 
             authMode === 'otp' ? 'Verify & Enter' : 'Send Recovery Link'}
            <ArrowRight className="w-5 h-5" />
          </button>
          
          {(authMode === 'login' || authMode === 'register') && (
            <>
              <div className="relative flex items-center py-4">
                <div className="flex-grow border-t border-cyber-border"></div>
                <span className="shrink-0 px-4 text-text-secondary text-sm">Or continue with</span>
                <div className="flex-grow border-t border-cyber-border"></div>
              </div>
              
              <button className="w-full bg-white text-black font-semibold py-3 rounded-lg flex items-center justify-center gap-2 hover:bg-gray-100 transition-colors">
                <svg className="w-5 h-5" viewBox="0 0 24 24">
                  <path d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" fill="#4285F4"/>
                  <path d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" fill="#34A853"/>
                  <path d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z" fill="#FBBC05"/>
                  <path d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z" fill="#EA4335"/>
                </svg>
                Google SSO
              </button>
            </>
          )}

          <div className="text-center text-sm text-text-secondary mt-6">
            {authMode === 'login' ? (
              <>Don't have an account? <button onClick={() => setAuthMode('register')} className="text-cyber-blue hover:text-white">Request Access</button></>
            ) : (
              <>Already have an account? <button onClick={() => setAuthMode('login')} className="text-cyber-blue hover:text-white">Sign In</button></>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
