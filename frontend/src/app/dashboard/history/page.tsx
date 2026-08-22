"use client";

import { useEffect, useState } from "react";
import {
  Search,
  Download,
  ShieldCheck,
  AlertTriangle,
  ShieldAlert,
  FileText,
  Link as LinkIcon,
  Image as ImageIcon,
} from "lucide-react";

type ScanRecord = {
  id: number;
  payload_type: string;
  payload_content: string;
  risk_score: number;
  risk_category: string;
  timestamp: string;
};

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

export default function HistoryPage() {
  const [history, setHistory] = useState<ScanRecord[]>([]);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    fetchHistory();
  }, []);

  const fetchHistory = async () => {
    try {
      setLoading(true);
      setError("");

      const response = await fetch(`${API_BASE}/api/history`);

      if (!response.ok) {
        throw new Error("Failed to fetch scan history");
      }

      const data = await response.json();

      setHistory(data);
    } catch (err) {
      console.error("History fetch error:", err);
      setError("Unable to load scan history.");
    } finally {
      setLoading(false);
    }
  };

  const getIcon = (type: string) => {
    switch (type.toLowerCase()) {
      case "url":
        return <LinkIcon className="w-4 h-4 text-text-secondary" />;

      case "image":
      case "qr":
        return <ImageIcon className="w-4 h-4 text-text-secondary" />;

      default:
        return <FileText className="w-4 h-4 text-text-secondary" />;
    }
  };

  const getStatusIcon = (category: string) => {
    switch (category) {
      case "Safe":
        return <ShieldCheck className="w-5 h-5 text-safe" />;

      case "Suspicious":
        return <AlertTriangle className="w-5 h-5 text-suspicious" />;

      case "High Risk":
      case "Critical":
        return <ShieldAlert className="w-5 h-5 text-danger" />;

      default:
        return null;
    }
  };

  const filteredHistory = history.filter((record) => {
    const query = search.toLowerCase();

    return (
      record.payload_type.toLowerCase().includes(query) ||
      record.payload_content.toLowerCase().includes(query) ||
      record.risk_category.toLowerCase().includes(query) ||
      String(record.id).includes(query)
    );
  });

  const exportCSV = () => {
    if (history.length === 0) return;

    const headers = [
      "ID",
      "Payload Type",
      "Payload Content",
      "Risk Score",
      "Risk Category",
      "Timestamp",
    ];

    const rows = history.map((record) => [
      record.id,
      record.payload_type,
      `"${String(record.payload_content).replace(/"/g, '""')}"`,
      record.risk_score,
      record.risk_category,
      record.timestamp,
    ]);

    const csv = [
      headers.join(","),
      ...rows.map((row) => row.join(",")),
    ].join("\n");

    const blob = new Blob([csv], {
      type: "text/csv;charset=utf-8;",
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = "shieldai-scan-history.csv";
    link.click();

    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">

      <header className="flex justify-between items-end">
        <div>
          <h1 className="text-3xl font-bold mb-2 text-white">
            Scan History
          </h1>

          <p className="text-text-secondary">
            Comprehensive logs of all analyzed payloads.
          </p>
        </div>

        <button
          onClick={exportCSV}
          disabled={history.length === 0}
          className="flex items-center gap-2 bg-cyber-card border border-cyber-border px-4 py-2 rounded-lg text-text-primary hover:text-white hover:border-cyber-blue transition-all disabled:opacity-40"
        >
          <Download className="w-4 h-4" />
          Export CSV
        </button>
      </header>

      {/* Search */}
      <div className="relative">
        <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-text-secondary w-5 h-5" />

        <input
          type="text"
          placeholder="Search scans..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="w-full bg-cyber-dark border border-cyber-border rounded-lg pl-10 pr-4 py-2.5 text-white focus:outline-none focus:border-cyber-blue"
        />
      </div>

      {/* Loading */}
      {loading && (
        <div className="glass-card rounded-xl p-10 text-center text-text-secondary">
          Loading scan history...
        </div>
      )}

      {/* Error */}
      {!loading && error && (
        <div className="glass-card rounded-xl p-10 text-center text-danger">
          {error}

          <button
            onClick={fetchHistory}
            className="block mx-auto mt-4 text-cyber-blue hover:text-white"
          >
            Retry
          </button>
        </div>
      )}

      {/* Empty */}
      {!loading && !error && filteredHistory.length === 0 && (
        <div className="glass-card rounded-xl p-10 text-center text-text-secondary">
          No scan history found.
        </div>
      )}

      {/* Table */}
      {!loading && !error && filteredHistory.length > 0 && (
        <div className="glass-card rounded-xl border border-cyber-border overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left">

              <thead className="bg-cyber-dark border-b border-cyber-border">
                <tr>
                  <th className="px-6 py-4 text-text-secondary font-medium text-sm">
                    Payload Type
                  </th>

                  <th className="px-6 py-4 text-text-secondary font-medium text-sm">
                    Content
                  </th>

                  <th className="px-6 py-4 text-text-secondary font-medium text-sm">
                    Risk Score
                  </th>

                  <th className="px-6 py-4 text-text-secondary font-medium text-sm">
                    Status
                  </th>

                  <th className="px-6 py-4 text-text-secondary font-medium text-sm">
                    Timestamp
                  </th>
                </tr>
              </thead>

              <tbody className="divide-y divide-cyber-border">

                {filteredHistory.map((record) => (
                  <tr
                    key={record.id}
                    className="hover:bg-cyber-dark/50 transition-colors"
                  >

                    <td className="px-6 py-4">
                      <div className="flex items-center gap-2">
                        {getIcon(record.payload_type)}

                        <span className="capitalize">
                          {record.payload_type}
                        </span>
                      </div>
                    </td>

                    <td className="px-6 py-4 text-white max-w-xs truncate">
                      {record.payload_content}
                    </td>

                    <td className="px-6 py-4">
                      <span className="font-mono text-white">
                        {record.risk_score}/100
                      </span>
                    </td>

                    <td className="px-6 py-4">
                      <div className="flex items-center gap-2">
                        {getStatusIcon(record.risk_category)}

                        <span
                          className={`text-sm ${
                            record.risk_category === "Safe"
                              ? "text-safe"
                              : record.risk_category === "Suspicious"
                              ? "text-suspicious"
                              : "text-danger"
                          }`}
                        >
                          {record.risk_category}
                        </span>
                      </div>
                    </td>

                    <td className="px-6 py-4 text-text-secondary text-sm">
                      {new Date(record.timestamp).toLocaleString()}
                    </td>

                  </tr>
                ))}

              </tbody>
            </table>
          </div>
        </div>
      )}

    </div>
  );
}