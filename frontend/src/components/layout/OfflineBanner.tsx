import { AlertCircle } from "lucide-react";
import { useOnlineStatus } from "@/hooks/useOnlineStatus";

export function OfflineBanner() {
  const isOnline = useOnlineStatus();
  if (isOnline) return null;

  return (
    <div
      role="status"
      className="fixed bottom-4 right-4 z-50 flex items-center gap-2 px-4 py-2 rounded-lg bg-[hsl(var(--threat-critical))] text-white shadow-lg"
    >
      <AlertCircle size={18} />
      <span>Offline — showing cached data</span>
    </div>
  );
}
