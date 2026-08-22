"use client";

import { useRef, useState } from "react";
import {
  UploadCloud,
  Link as LinkIcon,
  FileText,
  Smartphone,
  Image as ImageIcon,
  Video,
  Mic,
  FileWarning,
  Search,
  X,
} from "lucide-react";
import { motion, AnimatePresence } from "framer-motion";

type InputType =
  | "text"
  | "url"
  | "image"
  | "audio"
  | "video"
  | "pdf"
  | "qr";

interface ScanResult {
  risk_score: number;
  risk_category?: string;
  category?: string;
  evidence?: string[];
}

export default function AnalyzeEnginePage() {
  const [inputType, setInputType] = useState<InputType>("text");
  const [inputData, setInputData] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const inputTypes = [
    { id: "text" as InputType, label: "Text/SMS", icon: FileText },
    { id: "url" as InputType, label: "URL/Domain", icon: LinkIcon },
    {
      id: "image" as InputType,
      label: "Image/Screenshot",
      icon: ImageIcon,
    },
    { id: "audio" as InputType, label: "Audio/Voice", icon: Mic },
    { id: "video" as InputType, label: "Video", icon: Video },
    { id: "pdf" as InputType, label: "PDF/Document", icon: FileWarning },
    { id: "qr" as InputType, label: "QR Code", icon: Smartphone },
  ];

  // ---------------------------------------------------------
  // FILE TYPES
  // ---------------------------------------------------------

  const getAcceptedFiles = () => {
    switch (inputType) {
      case "image":
        return "image/png,image/jpeg,image/jpg,image/webp";

      case "audio":
        return "audio/mpeg,audio/wav,audio/mp4,audio/x-m4a,audio/*";

      case "video":
        return "video/mp4,video/webm,video/quicktime,video/*";

      case "pdf":
        return "application/pdf";

      case "qr":
        return "image/png,image/jpeg,image/jpg,image/webp";

      default:
        return "";
    }
  };

  const isFileMode =
    inputType === "image" ||
    inputType === "audio" ||
    inputType === "video" ||
    inputType === "pdf" ||
    inputType === "qr";

  // ---------------------------------------------------------
  // FILE VALIDATION
  // ---------------------------------------------------------

  const isValidFile = (file: File) => {
    if (inputType === "image" || inputType === "qr") {
      return file.type.startsWith("image/");
    }

    if (inputType === "audio") {
      return file.type.startsWith("audio/");
    }

    if (inputType === "video") {
      return file.type.startsWith("video/");
    }

    if (inputType === "pdf") {
      return file.type === "application/pdf";
    }

    return false;
  };

  // ---------------------------------------------------------
  // SELECT FILE
  // ---------------------------------------------------------

  const handleFileSelect = (file: File) => {
    if (!isValidFile(file)) {
      alert(
        `Invalid file type for ${inputTypes.find((x) => x.id === inputType)?.label}.`
      );
      return;
    }

    setSelectedFile(file);
    setInputData("");
    setScanResult(null);
  };

  // ---------------------------------------------------------
  // FILE INPUT
  // ---------------------------------------------------------

  const handleFileInputChange = (
    event: React.ChangeEvent<HTMLInputElement>
  ) => {
    const file = event.target.files?.[0];

    if (file) {
      handleFileSelect(file);
    }

    // Allows selecting the same file again later
    event.target.value = "";
  };

  // ---------------------------------------------------------
  // DRAG & DROP
  // ---------------------------------------------------------

  const handleDragOver = (event: React.DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = (event: React.DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);
  };

  const handleDrop = (event: React.DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);

    const file = event.dataTransfer.files?.[0];

    if (file) {
      handleFileSelect(file);
    }
  };

  // ---------------------------------------------------------
  // CHANGE INPUT TYPE
  // ---------------------------------------------------------

  const handleInputTypeChange = (type: InputType) => {
    setInputType(type);
    setInputData("");
    setSelectedFile(null);
    setScanResult(null);
  };

  // ---------------------------------------------------------
  // REMOVE SELECTED FILE
  // ---------------------------------------------------------

  const removeFile = () => {
    setSelectedFile(null);

    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  // ---------------------------------------------------------
  // SCAN
  // ---------------------------------------------------------

  const handleScan = async () => {
    if (isFileMode && !selectedFile) {
      return;
    }

    if (!isFileMode && !inputData.trim()) {
      return;
    }

    setIsScanning(true);
    setScanResult(null);

    try {
      const formData = new FormData();

      formData.append("payload_type", inputType);

      if (isFileMode && selectedFile) {
        formData.append("file", selectedFile);
      } else {
        formData.append("text_content", inputData);
      }

      const res = await fetch(
        "http://127.0.0.1:8000/api/analyze",
        {
          method: "POST",
          body: formData,
        }
      );

      if (!res.ok) {
        throw new Error(
          `Backend returned ${res.status}: ${res.statusText}`
        );
      }

      const data = await res.json();

      setScanResult(data);
    } catch (error) {
      console.error("Scan failed:", error);

      setScanResult({
        risk_score: 0,
        risk_category: "Error",
        evidence: [
          "Unable to connect to the ShieldAI backend.",
          "Make sure the FastAPI server is running on port 8000.",
        ],
      });
    } finally {
      setIsScanning(false);
    }
  };

  // ---------------------------------------------------------
  // INPUT PLACEHOLDER
  // ---------------------------------------------------------

  const getPlaceholder = () => {
    if (inputType === "text") {
      return "Paste text, SMS content, email, or message...";
    }

    if (inputType === "url") {
      return "Paste a URL or a message containing a URL...";
    }

    return "";
  };

  // ---------------------------------------------------------
  // SELECTED FILE LABEL
  // ---------------------------------------------------------

  const getFileDescription = () => {
    switch (inputType) {
      case "image":
        return "PNG, JPG, JPEG or WEBP";

      case "audio":
        return "MP3, WAV, M4A or other supported audio";

      case "video":
        return "MP4, WEBM, MOV or other supported video";

      case "pdf":
        return "PDF documents";

      case "qr":
        return "QR code image";

      default:
        return "";
    }
  };

  const riskCategory =
    scanResult?.risk_category || scanResult?.category || "Safe";

  // ---------------------------------------------------------
  // UI
  // ---------------------------------------------------------

  return (
    <div className="max-w-6xl mx-auto space-y-8 pb-12">
      {/* HEADER */}
      <header>
        <h1 className="text-3xl font-bold mb-2 text-white">
          Unified Universal Analyze Engine
        </h1>

        <p className="text-text-secondary">
          Drag and drop or enter payload to begin AI-powered threat
          detection.
        </p>
      </header>

      {/* INPUT TYPE BUTTONS */}
      <div className="flex flex-wrap gap-3">
        {inputTypes.map((type) => {
          const Icon = type.icon;

          return (
            <button
              key={type.id}
              onClick={() => handleInputTypeChange(type.id)}
              className={`flex items-center gap-2 px-4 py-3 rounded-lg transition-all ${
                inputType === type.id
                  ? "bg-cyber-blue text-cyber-dark font-semibold cyber-glow"
                  : "glass-card text-text-secondary hover:text-white"
              }`}
            >
              <Icon className="w-4 h-4" />

              {type.label}
            </button>
          );
        })}
      </div>

      {/* INGESTION ZONE */}
      <motion.div
        layout
        className={`glass-card border-2 border-dashed rounded-xl p-8 flex flex-col items-center justify-center min-h-[360px] text-center relative overflow-hidden transition-all ${
          isDragging
            ? "border-cyber-blue bg-cyber-blue/5"
            : "border-cyber-border"
        }`}
        onDragOver={isFileMode ? handleDragOver : undefined}
        onDragLeave={isFileMode ? handleDragLeave : undefined}
        onDrop={isFileMode ? handleDrop : undefined}
      >
        <UploadCloud className="w-16 h-16 text-cyber-blue mb-4 opacity-80" />

        <h3 className="text-xl font-bold text-white mb-2">
          Drag & Drop payload here
        </h3>

        <p className="text-text-secondary mb-6">
          {isFileMode
            ? "or click below to browse your files"
            : "or enter data manually below"}
        </p>

        {/* ------------------------------------------------ */}
        {/* TEXT / URL */}
        {/* ------------------------------------------------ */}

        {!isFileMode && (
          <textarea
            value={inputData}
            onChange={(e) => {
              setInputData(e.target.value);
              setScanResult(null);
            }}
            placeholder={getPlaceholder()}
            className="w-full max-w-3xl bg-cyber-dark border border-cyber-border rounded-lg p-4 text-white focus:outline-none focus:border-cyber-blue transition-colors resize-none h-36"
          />
        )}

        {/* ------------------------------------------------ */}
        {/* FILE UPLOAD */}
        {/* ------------------------------------------------ */}

        {isFileMode && (
          <>
            {/* REAL FILE INPUT */}
            <input
              ref={fileInputRef}
              type="file"
              accept={getAcceptedFiles()}
              onChange={handleFileInputChange}
              className="hidden"
            />

            {/* CLICKABLE FILE DROP ZONE */}
            {!selectedFile && (
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className={`w-full max-w-3xl bg-cyber-dark border rounded-lg p-8 text-text-secondary flex flex-col items-center justify-center min-h-[150px] transition-all cursor-pointer ${
                  isDragging
                    ? "border-cyber-blue"
                    : "border-cyber-border hover:border-cyber-blue hover:text-white"
                }`}
              >
                <UploadCloud className="w-10 h-10 text-cyber-blue mb-3" />

                <span className="text-lg font-semibold">
                  Click to browse files
                </span>

                <span className="text-sm mt-2">
                  {getFileDescription()}
                </span>
              </button>
            )}

            {/* SELECTED FILE */}
            {selectedFile && (
              <div className="w-full max-w-3xl bg-cyber-dark border border-cyber-blue rounded-lg p-5">
                <div className="flex items-center justify-between gap-4">
                  <div className="flex items-center gap-4 min-w-0">
                    <div className="p-3 rounded-lg bg-cyber-blue/10">
                      <FileText className="w-7 h-7 text-cyber-blue" />
                    </div>

                    <div className="text-left min-w-0">
                      <p className="text-white font-semibold truncate">
                        {selectedFile.name}
                      </p>

                      <p className="text-text-secondary text-sm mt-1">
                        {(selectedFile.size / 1024 / 1024).toFixed(2)} MB
                      </p>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={removeFile}
                    className="p-2 rounded-lg hover:bg-red-500/10 text-text-secondary hover:text-red-400 transition-colors"
                    title="Remove file"
                  >
                    <X className="w-5 h-5" />
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="mt-4 text-sm text-cyber-blue hover:underline"
                >
                  Choose another file
                </button>
              </div>
            )}
          </>
        )}

        {/* SCAN BUTTON */}
        <button
          onClick={handleScan}
          disabled={
            isScanning ||
            (isFileMode ? !selectedFile : !inputData.trim())
          }
          className={`mt-8 px-8 py-3 rounded-lg flex items-center gap-2 font-bold transition-all ${
            isScanning ||
            (isFileMode ? !selectedFile : !inputData.trim())
              ? "bg-cyber-border text-text-secondary cursor-not-allowed"
              : "bg-cyber-blue text-cyber-dark hover:bg-opacity-90 cyber-glow"
          }`}
        >
          {isScanning ? (
            <motion.div
              animate={{ rotate: 360 }}
              transition={{
                repeat: Infinity,
                duration: 1,
                ease: "linear",
              }}
            >
              <Search className="w-5 h-5" />
            </motion.div>
          ) : (
            <Search className="w-5 h-5" />
          )}

          {isScanning
            ? "Analyzing Payload..."
            : "Initiate Scan"}
        </button>
      </motion.div>

      {/* ------------------------------------------------ */}
      {/* EXPLAINABLE AI RESULT */}
      {/* ------------------------------------------------ */}

      <AnimatePresence>
        {scanResult && (
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -20 }}
            className={`glass-card p-6 rounded-xl border-l-4 ${
              riskCategory === "Safe"
                ? "border-l-safe"
                : riskCategory === "Suspicious"
                ? "border-l-suspicious"
                : riskCategory === "High Risk"
                ? "border-l-danger"
                : "border-l-danger"
            }`}
          >
            <div className="flex flex-col md:flex-row gap-8 items-start">
              {/* SCORE */}
              <div className="flex flex-col items-center justify-center p-6 bg-cyber-dark rounded-full w-40 h-40 shrink-0 shadow-lg border border-cyber-border relative">
                <span className="text-sm text-text-secondary absolute top-4">
                  Risk Score
                </span>

                <span
                  className={`text-5xl font-black ${
                    riskCategory === "Safe"
                      ? "text-safe"
                      : riskCategory === "Suspicious"
                      ? "text-suspicious"
                      : "text-danger"
                  }`}
                >
                  {scanResult.risk_score}
                </span>

                <span className="text-xs uppercase tracking-widest mt-1 text-white absolute bottom-6">
                  {riskCategory}
                </span>
              </div>

              {/* EVIDENCE */}
              <div className="flex-1 w-full">
                <h3 className="text-xl font-bold text-white mb-4">
                  Explainable AI Evidence
                </h3>

                {scanResult.evidence &&
                scanResult.evidence.length > 0 ? (
                  <ul className="space-y-3">
                    {scanResult.evidence.map(
                      (item: string, i: number) => (
                        <li
                          key={i}
                          className="flex items-start gap-3 bg-cyber-dark p-3 rounded-lg border border-cyber-border"
                        >
                          <div
                            className={`w-2 h-2 rounded-full mt-2 shrink-0 ${
                              riskCategory === "Safe"
                                ? "bg-safe"
                                : riskCategory === "Suspicious"
                                ? "bg-suspicious"
                                : "bg-danger"
                            }`}
                          />

                          <span className="text-text-primary">
                            {item}
                          </span>
                        </li>
                      )
                    )}
                  </ul>
                ) : (
                  <div className="bg-cyber-dark p-4 rounded-lg border border-cyber-border text-text-secondary">
                    No evidence was returned by the analyzer.
                  </div>
                )}
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}