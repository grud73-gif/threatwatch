import { useEffect, useState } from "react";
import countries from "i18n-iso-countries";
import en from "i18n-iso-countries/langs/en.json";

countries.registerLocale(en);

export class AuthError extends Error {}

export async function api(path, { method = "GET", body, params } = {}) {
  const qs = params
    ? "?" + new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v != null && v !== false))
    : "";
  const res = await fetch(`/api${path}${qs}`, {
    method,
    credentials: "same-origin",
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401) throw new AuthError("Not signed in");
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || res.statusText);
  return res.json();
}

/** Fetches path whenever params or the refresh tick change. Keeps the last data while reloading. */
export function useApi(path, params, tick, onAuthError) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const key = path + JSON.stringify(params || {});
  useEffect(() => {
    if (!path) return;
    let live = true;
    setState((s) => ({ ...s, loading: true }));
    api(path, { params })
      .then((data) => live && setState({ data, error: null, loading: false }))
      .catch((e) => {
        if (e instanceof AuthError) onAuthError?.();
        if (live) setState((s) => ({ ...s, error: e.message, loading: false }));
      });
    return () => { live = false; };
  }, [key, tick]);
  return state;
}

const EXTRA = { XK: "Kosovo", UK: "United Kingdom" };
export const countryName = (code) =>
  !code ? "Unknown" : EXTRA[code] || countries.getName(code, "en", { select: "alias" }) || code;
export const numericToAlpha2 = (n) => countries.numericToAlpha2(n);

export const fmtDate = (iso) =>
  iso ? new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short" }) : "–";
export const fmtDateTime = (iso) =>
  iso
    ? new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })
    : "–";
export const ago = (iso) => {
  if (!iso) return "never";
  const m = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
  if (m < 1) return "just now";
  if (m < 60) return `${m} min ago`;
  if (m < 48 * 60) return `${Math.round(m / 60)} h ago`;
  return `${Math.round(m / 1440)} days ago`;
};

export const STATUS = {
  claimed: { label: "Claimed", cls: "border-dashed border-amber-400/70 text-amber-300 bg-amber-400/5" },
  company_confirmed: { label: "Company confirmed", cls: "border-sky-400/70 text-sky-200 bg-sky-400/10" },
  officially_confirmed: { label: "Officially confirmed", cls: "border-rose-400/80 text-rose-100 bg-rose-500/20" },
};

export const GROUP_COLOURS = [
  "#22d3ee", "#f472b6", "#a78bfa", "#fbbf24", "#34d399", "#fb923c", "#60a5fa", "#e879f9",
  "#a3e635", "#f87171", "#2dd4bf", "#c084fc",
];
