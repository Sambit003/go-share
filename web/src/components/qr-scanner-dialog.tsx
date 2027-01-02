"use client";

import * as React from "react";
import { Camera, ImageUp, Loader2, ShieldAlert } from "lucide-react";
import { SecureContextPrompt } from "@/components/tls-upgrade-banner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

interface BarcodeDetectorLike {
  detect(source: ImageBitmapSource): Promise<Array<{ rawValue?: string }>>;
}

interface QRScannerDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title?: string;
  description?: string;
  onScan: (rawValue: string) => void;
}

type JsQRDecodeFn = (
  data: Uint8ClampedArray,
  width: number,
  height: number,
  options?: { inversionAttempts?: "dontInvert" | "onlyInvert" | "attemptBoth" | "invertFirst" }
) => { data: string } | null;

let cachedJsQR: JsQRDecodeFn | null = null;
async function loadJsQR(): Promise<JsQRDecodeFn> {
  if (cachedJsQR) return cachedJsQR;
  const mod = await import("jsqr");
  cachedJsQR = (mod.default ?? mod) as unknown as JsQRDecodeFn;
  return cachedJsQR;
}

export const QRScannerDialog = React.memo(function QRScannerDialog({
  open,
  onOpenChange,
  title = "Scan QR Code",
  description = "Point your camera at a Go-Share QR code to connect, drop files, or join a room.",
  onScan,
}: QRScannerDialogProps) {
  const videoRef = React.useRef<HTMLVideoElement | null>(null);
  const canvasRef = React.useRef<HTMLCanvasElement | null>(null);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const onScanRef = React.useRef(onScan);
  onScanRef.current = onScan;
  const onOpenChangeRef = React.useRef(onOpenChange);
  onOpenChangeRef.current = onOpenChange;

  const [status, setStatus] = React.useState<"starting" | "scanning" | "insecure" | "error">("starting");
  const [errorMsg, setErrorMsg] = React.useState("");

  React.useEffect(() => {
    if (!open) return;

    let cancelled = false;
    let stream: MediaStream | null = null;
    let timer: number | null = null;

    const stopAll = () => {
      if (timer !== null) {
        window.clearTimeout(timer);
        timer = null;
      }
      if (stream) {
        stream.getTracks().forEach((t) => t.stop());
        stream = null;
      }
      if (videoRef.current) {
        videoRef.current.srcObject = null;
      }
      if (canvasRef.current) {
        canvasRef.current.width = 0;
        canvasRef.current.height = 0;
      }
    };

    const startCamera = async () => {
      if (typeof window === "undefined") return;
      if (!window.isSecureContext || !navigator.mediaDevices?.getUserMedia) {
        setStatus("insecure");
        setErrorMsg(
          "Your browser needs private HTTPS to open the live camera. Run the one-time setup, or choose a photo of the QR code below."
        );
        return;
      }

      setStatus("starting");
      setErrorMsg("");

      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } },
          audio: false,
        });
        if (cancelled) {
          stopAll();
          return;
        }
        const video = videoRef.current;
        if (!video) {
          stopAll();
          return;
        }
        video.srcObject = stream;
        await video.play();
        if (cancelled) {
          stopAll();
          return;
        }
        setStatus("scanning");

        let detector: BarcodeDetectorLike | null = null;
        const win = window as unknown as {
          BarcodeDetector?: new (opts: { formats: string[] }) => BarcodeDetectorLike;
        };
        if (typeof win.BarcodeDetector === "function") {
          try {
            detector = new win.BarcodeDetector({ formats: ["qr_code"] });
          } catch {
            detector = null;
          }
        }

        // Only download jsqr fallback if the browser lacks native BarcodeDetector.
        let fallbackDecode: JsQRDecodeFn | null = null;
        if (!detector) {
          fallbackDecode = await loadJsQR();
          if (cancelled) {
            stopAll();
            return;
          }
        }

        const scanFrame = async () => {
          if (cancelled) return;
          // Pause frame decoding when tab is hidden to save battery & CPU.
          if (typeof document !== "undefined" && document.hidden) {
            timer = window.setTimeout(scanFrame, 500);
            return;
          }
          const v = videoRef.current;
          const c = canvasRef.current;
          if (v && v.readyState >= 2 && v.videoWidth > 0 && v.videoHeight > 0) {
            try {
              if (detector) {
                const hits = await detector.detect(v);
                const val = hits.find((h) => h.rawValue)?.rawValue?.trim();
                if (val) {
                  stopAll();
                  onScanRef.current(val);
                  onOpenChangeRef.current(false);
                  return;
                }
              } else if (c && fallbackDecode) {
                const scale = Math.min(1, 640 / Math.max(v.videoWidth, v.videoHeight));
                const w = Math.max(1, Math.round(v.videoWidth * scale));
                const h = Math.max(1, Math.round(v.videoHeight * scale));
                if (c.width !== w || c.height !== h) {
                  c.width = w;
                  c.height = h;
                }
                const ctx = c.getContext("2d", { willReadFrequently: true });
                if (ctx) {
                  ctx.drawImage(v, 0, 0, w, h);
                  const img = ctx.getImageData(0, 0, w, h);
                  const decoded = fallbackDecode(img.data, w, h, { inversionAttempts: "dontInvert" });
                  if (decoded?.data) {
                    stopAll();
                    onScanRef.current(decoded.data.trim());
                    onOpenChangeRef.current(false);
                    return;
                  }
                }
              }
            } catch {
              // ignore transient frame read errors
            }
          }
          timer = window.setTimeout(scanFrame, 140);
        };

        timer = window.setTimeout(scanFrame, 150);
      } catch (err) {
        stopAll();
        if (cancelled) return;
        setStatus("error");
        setErrorMsg(
          err instanceof Error
            ? err.message
            : "Camera access was blocked. Allow camera permissions or pick a QR photo below."
        );
      }
    };

    void startCamera();

    return () => {
      cancelled = true;
      stopAll();
    };
  }, [open]);

  const handleImageFile = async (file: File) => {
    let bitmap: ImageBitmap | null = null;
    try {
      const [loadedBitmap, decode] = await Promise.all([createImageBitmap(file), loadJsQR()]);
      bitmap = loadedBitmap;
      const canvas = document.createElement("canvas");
      const scale = Math.min(1, 1024 / Math.max(bitmap.width, bitmap.height));
      canvas.width = Math.max(1, Math.round(bitmap.width * scale));
      canvas.height = Math.max(1, Math.round(bitmap.height * scale));
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      if (!ctx) return;
      ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const decoded = decode(imgData.data, canvas.width, canvas.height, { inversionAttempts: "attemptBoth" });
      canvas.width = 0;
      canvas.height = 0;
      if (decoded?.data) {
        onScanRef.current(decoded.data.trim());
        onOpenChangeRef.current(false);
      } else {
        setErrorMsg("No QR code found in that image. Try a clearer photo or frame it closer.");
      }
    } catch {
      setErrorMsg("Could not read that image file.");
    } finally {
      bitmap?.close?.();
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader className="min-w-0 pr-6">
          <DialogTitle className="flex items-center gap-2 truncate">
            <Camera className="h-4 w-4 shrink-0" /> <span className="truncate">{title}</span>
          </DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>

        <div className="space-y-3">
          {status === "insecure" ? (
            <SecureContextPrompt
              feature="Live Camera QR Scanner"
              description="Your browser needs private HTTPS for the live camera. Complete the one-time setup or pick a photo below."
            />
          ) : status === "error" ? (
            <div className="rounded-xl border border-border/80 bg-secondary/40 p-5 text-center">
              <ShieldAlert className="mx-auto h-7 w-7 text-muted-foreground" />
              <p className="mt-2.5 text-xs leading-relaxed text-muted-foreground">{errorMsg}</p>
            </div>
          ) : (
            <div className="relative overflow-hidden rounded-xl border border-border bg-black">
              <video
                ref={videoRef}
                playsInline
                muted
                autoPlay
                className="aspect-[4/3] w-full object-cover"
              />
              {/* Responsive viewfinder corner frame without oversized shadow paint */}
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center bg-black/25">
                <div className="aspect-square h-[68%] max-h-44 max-w-44 rounded-xl border-2 border-white/90 bg-transparent" />
              </div>
              <div
                className={`pointer-events-none absolute inset-0 flex items-center justify-center gap-2 bg-black/70 text-xs text-white/85 transition-opacity duration-200 ease-out-quint ${
                  status === "starting" ? "opacity-100" : "opacity-0"
                }`}
              >
                <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" />
                <span>Starting camera…</span>
              </div>
            </div>
          )}

          <canvas ref={canvasRef} className="hidden" />

          {errorMsg && status === "scanning" && (
            <p className="text-center text-xs text-destructive">{errorMsg}</p>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <input
              ref={fileInputRef}
              type="file"
              accept="image/*"
              capture="environment"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void handleImageFile(f);
                e.target.value = "";
              }}
            />
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => fileInputRef.current?.click()}
            >
              <ImageUp className="h-3.5 w-3.5" /> Scan from Photo
            </Button>
            <Button type="button" variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
});
