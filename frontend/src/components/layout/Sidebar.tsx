import {
  Activity,
  Brain,
  ChevronLeft,
  ChevronRight,
  LayoutDashboard,
  Network,
  Search,
  Settings,
  Shield,
} from "lucide-react";
import { NavLink } from "react-router-dom";
import { useAppStore } from "@/stores/useAppStore";
import { cn } from "@/utils/cn";

const navItems = [
  { path: "/", label: "Dashboard", icon: LayoutDashboard },
  { path: "/timeline", label: "Timeline", icon: Activity },
  { path: "/hosts", label: "Hosts", icon: Network },
  { path: "/hunt", label: "Hunt Builder", icon: Search },
  { path: "/mitre", label: "MITRE ATT&CK", icon: Shield },
  { path: "/models", label: "Models", icon: Brain },
  { path: "/rules", label: "Rules", icon: Settings },
];

export function Sidebar() {
  const { sidebarOpen, toggleSidebar } = useAppStore();
  return (
    <aside
      aria-label="Primary navigation"
      className={cn(
        "fixed md:static inset-y-0 left-0 z-40 flex flex-col bg-[hsl(var(--bg-secondary))] border-r border-[hsl(var(--border))] transition-all duration-200",
        sidebarOpen ? "w-64" : "w-20",
      )}
    >
      <div className="flex h-16 items-center justify-between px-4 border-b border-[hsl(var(--border))]">
        <span className={cn("font-semibold text-lg truncate", sidebarOpen ? "block" : "hidden")}>
          Spectra
        </span>
        <button
          type="button"
          onClick={toggleSidebar}
          className="p-1 rounded hover:bg-[hsl(var(--bg-tertiary))]"
          aria-label={sidebarOpen ? "Collapse sidebar" : "Expand sidebar"}
        >
          {sidebarOpen ? <ChevronLeft size={18} /> : <ChevronRight size={18} />}
        </button>
      </div>
      <nav className="flex-1 p-2 space-y-1 overflow-y-auto scrollbar-thin">
        {navItems.map(({ path, label, icon: Icon }) => (
          <NavLink
            key={path}
            to={path}
            end={path === "/"}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-colors",
                isActive
                  ? "bg-[hsl(var(--ring))] text-white"
                  : "text-[hsl(var(--fg-secondary))] hover:bg-[hsl(var(--bg-tertiary))] hover:text-[hsl(var(--fg-primary))]",
                !sidebarOpen && "justify-center",
              )
            }
          >
            <Icon size={18} className="flex-shrink-0" />
            {sidebarOpen ? <span>{label}</span> : null}
          </NavLink>
        ))}
      </nav>
      <div className="p-2 border-t border-[hsl(var(--border))]">
        <div
          className="px-3 py-2 text-xs text-[hsl(var(--fg-muted))] truncate"
          title="v0.1.0"
        >
          {sidebarOpen ? "Spectra v0.1.0" : "v0.1"}
        </div>
      </div>
    </aside>
  );
}
