"use client";

import { useEffect, useState } from "react";

import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
} from "lucide-react";

import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  BarChart,
  Bar,
} from "recharts";


/* ============================================================
   API CONFIGURATION
   ============================================================ */

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL ||
  "http://127.0.0.1:8000";


/* ============================================================
   TYPES
   ============================================================ */

type ThreatVolume = {
  name: string;
  date: string;
  attacks: number;
  safe: number;
};

type CategoryData = {
  name: string;
  count: number;
};

type SecurityOverview = {
  system_health: number;
  total_scans: number;
  safe_scans: number;
  suspicious_scans: number;
  high_risk_scans: number;
  critical_scans: number;
  threat_scans: number;
  threat_volume: ThreatVolume[];
  category_data: CategoryData[];
};


/* ============================================================
   DASHBOARD
   ============================================================ */

export default function DashboardPage() {

  const [overview, setOverview] =
    useState<SecurityOverview | null>(null);

  const [loading, setLoading] =
    useState(true);

  const [error, setError] =
    useState("");


  /* ==========================================================
     LOAD SECURITY OVERVIEW
     ========================================================== */

  const loadOverview = async () => {

    try {

      setLoading(true);

      setError("");

      const response = await fetch(
        `${API_BASE}/api/security-overview`,
        {
          method: "GET",

          cache: "no-store",
        }
      );


      if (!response.ok) {

        throw new Error(
          `Backend returned ${response.status}`
        );

      }


      const data =
        await response.json();


      setOverview(data);

    } catch (err) {

      console.error(
        "Security overview error:",
        err
      );

      setError(
        "Unable to load real-time security data."
      );

    } finally {

      setLoading(false);

    }

  };


  /* ==========================================================
     LOAD ON PAGE OPEN
     ========================================================== */

  useEffect(() => {

    loadOverview();

  }, []);


  /* ==========================================================
     LOADING STATE
     ========================================================== */

  if (loading) {

    return (
      <div className="space-y-8">

        <header>
          <h1 className="text-3xl font-bold mb-2 text-white">
            Security Overview
          </h1>

          <p className="text-text-secondary">
            Real-time threat telemetry and system health.
          </p>
        </header>


        <div className="glass-card rounded-xl p-10 text-center">

          <RefreshCw className="w-8 h-8 text-cyber-blue animate-spin mx-auto mb-4" />

          <p className="text-text-secondary">
            Loading real-time security data...
          </p>

        </div>

      </div>
    );

  }


  /* ==========================================================
     ERROR STATE
     ========================================================== */

  if (error || !overview) {

    return (
      <div className="space-y-8">

        <header>
          <h1 className="text-3xl font-bold mb-2 text-white">
            Security Overview
          </h1>

          <p className="text-text-secondary">
            Real-time threat telemetry and system health.
          </p>
        </header>


        <div className="glass-card rounded-xl p-10 text-center">

          <ShieldAlert className="w-10 h-10 text-danger mx-auto mb-4" />

          <p className="text-danger mb-4">
            {error ||
              "Unable to load security overview."}
          </p>


          <button
            onClick={loadOverview}
            className="inline-flex items-center gap-2 bg-cyber-blue text-cyber-dark font-bold px-5 py-2.5 rounded-lg hover:bg-opacity-90 transition-all"
          >

            <RefreshCw className="w-4 h-4" />

            Retry

          </button>

        </div>

      </div>
    );

  }


  /* ==========================================================
     REAL DATA
     ========================================================== */

  const threatData =
    overview.threat_volume || [];


  const categoryData =
    overview.category_data || [];


  /* ==========================================================
     MAIN UI
     ========================================================== */

  return (

    <div className="space-y-8">


      {/* ======================================================
          HEADER
          ====================================================== */}

      <header className="flex justify-between items-start">

        <div>

          <h1 className="text-3xl font-bold mb-2 text-white">
            Security Overview
          </h1>

          <p className="text-text-secondary">
            Real-time threat telemetry and system health.
          </p>

        </div>


        <button
          onClick={loadOverview}
          className="flex items-center gap-2 bg-cyber-card border border-cyber-border px-4 py-2 rounded-lg text-text-primary hover:text-white hover:border-cyber-blue transition-all"
        >

          <RefreshCw className="w-4 h-4" />

          Refresh

        </button>

      </header>


      {/* ======================================================
          METRICS
          ====================================================== */}

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-6">


        {/* SYSTEM HEALTH */}

        <div className="glass-card p-6 rounded-xl border-l-4 border-l-cyber-blue flex flex-col">

          <div className="flex justify-between items-start mb-4">

            <span className="text-text-secondary font-medium">
              System Health
            </span>

            <Activity className="w-5 h-5 text-cyber-blue" />

          </div>


          <span className="text-4xl font-bold text-white cyber-glow-text">

            {overview.system_health}%

          </span>


          <span className="text-sm text-safe mt-2">

            {overview.total_scans === 0
              ? "No scans yet"
              : "Based on recent scans"}

          </span>

        </div>


        {/* SAFE SCANS */}

        <div className="glass-card p-6 rounded-xl border-l-4 border-l-safe flex flex-col">

          <div className="flex justify-between items-start mb-4">

            <span className="text-text-secondary font-medium">
              Safe Scans
            </span>

            <ShieldCheck className="w-5 h-5 text-safe" />

          </div>


          <span className="text-4xl font-bold text-white">

            {overview.safe_scans}

          </span>


          <span className="text-sm text-text-secondary mt-2">

            Last 7 days

          </span>

        </div>


        {/* SUSPICIOUS */}

        <div className="glass-card p-6 rounded-xl border-l-4 border-l-suspicious flex flex-col">

          <div className="flex justify-between items-start mb-4">

            <span className="text-text-secondary font-medium">
              Suspicious
            </span>

            <AlertTriangle className="w-5 h-5 text-suspicious" />

          </div>


          <span className="text-4xl font-bold text-white">

            {overview.suspicious_scans}

          </span>


          <span className="text-sm text-text-secondary mt-2">

            Requires review

          </span>

        </div>


        {/* HIGH RISK + CRITICAL */}

        <div className="glass-card p-6 rounded-xl border-l-4 border-l-danger flex flex-col">

          <div className="flex justify-between items-start mb-4">

            <span className="text-text-secondary font-medium">
              Critical Threats
            </span>

            <ShieldAlert className="w-5 h-5 text-danger" />

          </div>


          <span className="text-4xl font-bold text-white">

            {overview.high_risk_scans +
              overview.critical_scans}

          </span>


          <span className="text-sm text-danger mt-2">

            High Risk + Critical

          </span>

        </div>

      </div>


      {/* ======================================================
          TOTAL SCANS INFORMATION
          ====================================================== */}

      <div className="glass-card rounded-xl p-5 border border-cyber-border">

        <div className="flex items-center justify-between">

          <div>

            <p className="text-text-secondary text-sm">
              Total scans analyzed
            </p>

            <p className="text-2xl font-bold text-white mt-1">

              {overview.total_scans}

            </p>

          </div>


          <div className="text-right">

            <p className="text-text-secondary text-sm">
              Threat scans
            </p>

            <p className="text-2xl font-bold text-danger mt-1">

              {overview.threat_scans}

            </p>

          </div>

        </div>

      </div>


      {/* ======================================================
          CHARTS
          ====================================================== */}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">


        {/* ====================================================
            THREAT VOLUME
            ==================================================== */}

        <div className="glass-card p-6 rounded-xl lg:col-span-2">

          <h3 className="text-lg font-semibold text-white mb-6">

            Threat Volume (7 Days)

          </h3>


          <div className="h-[300px] w-full">

            {threatData.length === 0 ? (

              <div className="h-full flex items-center justify-center text-text-secondary">

                No scan data available yet.

              </div>

            ) : (

              <ResponsiveContainer
                width="100%"
                height="100%"
              >

                <AreaChart
                  data={threatData}
                  margin={{
                    top: 10,
                    right: 30,
                    left: 0,
                    bottom: 0,
                  }}
                >

                  <defs>

                    <linearGradient
                      id="colorAttacks"
                      x1="0"
                      y1="0"
                      x2="0"
                      y2="1"
                    >

                      <stop
                        offset="5%"
                        stopColor="#ef4444"
                        stopOpacity={0.3}
                      />

                      <stop
                        offset="95%"
                        stopColor="#ef4444"
                        stopOpacity={0}
                      />

                    </linearGradient>


                    <linearGradient
                      id="colorSafe"
                      x1="0"
                      y1="0"
                      x2="0"
                      y2="1"
                    >

                      <stop
                        offset="5%"
                        stopColor="#00f0ff"
                        stopOpacity={0.3}
                      />

                      <stop
                        offset="95%"
                        stopColor="#00f0ff"
                        stopOpacity={0}
                      />

                    </linearGradient>

                  </defs>


                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke="#1e293b"
                  />


                  <XAxis
                    dataKey="name"
                    stroke="#94a3b8"
                  />


                  <YAxis
                    stroke="#94a3b8"
                    allowDecimals={false}
                  />


                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0a1120",
                      borderColor: "#1e293b",
                      color: "#e2e8f0",
                    }}

                    itemStyle={{
                      color: "#e2e8f0",
                    }}
                  />


                  <Area
                    type="monotone"
                    dataKey="attacks"
                    name="Threats"
                    stroke="#ef4444"
                    fillOpacity={1}
                    fill="url(#colorAttacks)"
                  />


                  <Area
                    type="monotone"
                    dataKey="safe"
                    name="Safe"
                    stroke="#00f0ff"
                    fillOpacity={1}
                    fill="url(#colorSafe)"
                  />

                </AreaChart>

              </ResponsiveContainer>

            )}

          </div>

        </div>


        {/* ====================================================
            THREAT CATEGORIES
            ==================================================== */}

        <div className="glass-card p-6 rounded-xl">

          <h3 className="text-lg font-semibold text-white mb-6">

            Threat Categories

          </h3>


          <div className="h-[300px] w-full">

            {categoryData.length === 0 ? (

              <div className="h-full flex items-center justify-center text-text-secondary text-center">

                No scan categories available yet.

              </div>

            ) : (

              <ResponsiveContainer
                width="100%"
                height="100%"
              >

                <BarChart
                  data={categoryData}
                  layout="vertical"
                  margin={{
                    top: 5,
                    right: 30,
                    left: 20,
                    bottom: 5,
                  }}
                >

                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke="#1e293b"
                    horizontal={true}
                    vertical={false}
                  />


                  <XAxis
                    type="number"
                    stroke="#94a3b8"
                    allowDecimals={false}
                  />


                  <YAxis
                    dataKey="name"
                    type="category"
                    stroke="#94a3b8"
                    width={100}
                  />


                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0a1120",
                      borderColor: "#1e293b",
                    }}

                    cursor={{
                      fill: "rgba(30, 41, 59, 0.5)",
                    }}
                  />


                  <Bar
                    dataKey="count"
                    name="Scans"
                    fill="#f59e0b"
                    radius={[
                      0,
                      4,
                      4,
                      0,
                    ]}
                  />

                </BarChart>

              </ResponsiveContainer>

            )}

          </div>

        </div>

      </div>


      {/* ======================================================
          LIVE STATUS
          ====================================================== */}

      <div className="glass-card rounded-xl p-5 border border-cyber-border">

        <div className="flex items-center gap-3">

          <div className="w-3 h-3 rounded-full bg-safe animate-pulse" />

          <span className="text-text-secondary">

            Security telemetry connected to the ShieldAI
            analysis database.

          </span>

        </div>

      </div>

    </div>

  );
}