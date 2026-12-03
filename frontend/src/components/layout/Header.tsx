import { Bell, Moon, Search, Sun } from "lucide-react";
import { Button } from "@/components/common/Button";
import { useAppStore } from "@/stores/useAppStore";
import { ConnectionIndicator } from "./ConnectionIndicator";

export function Header() {
  const { theme, setTheme } = useAppStore();
  return (
    <header className="sticky top-0 z-30 h-14 bg-[hsl(var(--bg-primary))]/80 backdrop-blur-sm border-b border-[hsl(var(--border))] flex items-center gap-4 px-4 lg:px-6">
      <div className="flex-1 flex items-center gap-4">
        <div className="relative hidden md:block w-72">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-[hsl(var(--fg-muted))] w-4 h-4" />
          <input
            type="search"
            aria-label="Search alerts, hosts, rules"
            placeholder="Search alerts, hosts, rules..."
            className="w-full h-8 pl-10 pr-4 rounded-lg bg-[hsl(var(--bg-tertiary))] border border-[hsl(var(--border))] text-sm focus:outline-none focus:ring-2 focus:ring-[hsl(var(--ring))]"
          />
        </div>
      </div>
      <div className="flex items-center gap-2">
        <ConnectionIndicator />
        <Button
          variant="ghost"
          size="sm"
          aria-label="Toggle theme"
          onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
        >
          {theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}
        </Button>
        <Button variant="ghost" size="sm" aria-label="Notifications">
          <Bell size={18} />
        </Button>
        <div className="w-px h-6 bg-[hsl(var(--border))] mx-1" />
        <div className="flex items-center gap-2 pl-2">
          <div className="w-8 h-8 rounded-full bg-[hsl(var(--ring))] flex items-center justify-center text-white text-sm font-medium">
            A
          </div>
          <div className="hidden md:block">
            <p className="text-sm font-medium">Analyst</p>
            <p className="text-xs text-[hsl(var(--fg-muted))]">admin@spectra.local</p>
          </div>
        </div>
      </div>
    </header>
  );
}
