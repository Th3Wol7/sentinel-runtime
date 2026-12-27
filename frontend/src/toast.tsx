import { createContext, useContext } from "react";

export type Notify = (opts: { title: string; body?: string; intent?: "success" | "error" | "warning" | "info" }) => void;

// App provides the real dispatcher; default is a no-op so components can call it safely.
export const NotifyContext = createContext<Notify>(() => {});

export function useNotify(): Notify {
  return useContext(NotifyContext);
}
