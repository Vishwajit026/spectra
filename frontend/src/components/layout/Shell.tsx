import type { ReactNode } from "react";
import { Outlet } from "react-router-dom";
import { useAppStore } from "@/stores/useAppStore";
import { cn } from "@/utils/cn";
import { Header } from "./Header";
import { Sidebar } from "./Sidebar";

export interface ShellProps {
  children?: ReactNode;
}

export function Shell({ children }: ShellProps) {
  const { sidebarOpen } = useAppStore();
  return (
    <div className="min-h-screen bg-[hsl(var(--bg-primary))] flex">
      <Sidebar />
      <div
        className={cn(
          "flex-1 flex flex-col min-w-0 transition-all duration-200",
          sidebarOpen ? "lg:pl-0" : "lg:pl-0",
        )}
      >
        <Header />
        <main className="flex-1 p-4 lg:p-6 overflow-auto">{children ?? <Outlet />}</main>
      </div>
    </div>
  );
}
