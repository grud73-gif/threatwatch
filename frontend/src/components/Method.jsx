import { Ext } from "./ui";

// Plain-English names for the common ways in (MITRE ATT&CK initial-access techniques).
const PLAIN = {
  T1078: "Stolen or bought logins",
  T1566: "Phishing emails and messages",
  T1190: "Hacking internet-facing systems (unpatched software)",
  T1133: "Remote access services (VPN, RDP, Citrix)",
  T1091: "Infected USB drives",
  T1189: "Booby-trapped websites",
  T1110: "Password guessing",
  T1195: "Compromised supplier or software update",
  T1199: "Trusted third party, e.g. IT supplier",
  T1200: "Rogue hardware plugged in",
  T1204: "Tricking someone into running a file",
  T1659: "Injected web content",
  T1669: "Wi-Fi networks",
  T1548: "Abusing admin permission prompts",
};
export const plainName = (id, name) => {
  const base = PLAIN[(id || "").split(".")[0]];
  if (!base) return name;
  const sub = (id || "").includes(".") && (name || "").includes(":") ? name.split(":").slice(1).join(":").trim() : "";
  return sub ? `${base}: ${sub.toLowerCase()}` : base;
};

export const mitreUrl = (id) => `https://attack.mitre.org/techniques/${(id || "").replace(".", "/")}/`;

const TOOL_LABELS = {
  CredentialTheft: "Credential theft",
  DefenseEvasion: "Defence evasion",
  DiscoveryEnum: "Discovery",
  Exfiltration: "Exfiltration",
  LOLBAS: "Built-in Windows tools",
  Networking: "Networking",
  Offsec: "Offensive security tools",
  RMM_Tools: "Remote access tools",
  RMM: "Remote access tools",
};

export function Section({ title, children, note }) {
  return (
    <section>
      <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">{title}</h4>
      {note && <p className="mb-2 text-[11px] text-slate-500">{note}</p>}
      {children}
    </section>
  );
}

export function CveChip({ c }) {
  return (
    <span className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800/60 px-1.5 py-0.5 text-[11px]">
      <Ext href={`https://nvd.nist.gov/vuln/detail/${c.cve_id}`} className="font-mono text-slate-100">{c.cve_id}</Ext>
      {c.vendor && <span className="text-slate-400">{c.vendor} {c.product}</span>}
      {c.in_kev
        ? <span className="rounded bg-cyan-500/20 px-1 text-[9.5px] font-semibold uppercase text-cyan-200" title="In CISA's Known Exploited Vulnerabilities catalogue">KEV</span>
        : <span className="text-[9.5px] uppercase text-slate-500" title="Not in CISA's KEV catalogue">not in KEV</span>}
      {c.ransomware_use ? <span className="rounded bg-rose-500/20 px-1 text-[9.5px] font-semibold uppercase text-rose-300">ransomware use</span> : null}
    </span>
  );
}

/** A group's known playbook: how it gets in, the CVEs it exploits, its tools and later stages. */
export default function MethodView({ method, group }) {
  if (!method?.has_profile)
    return (
      <p className="rounded-md border border-slate-800 bg-slate-950/50 p-3 text-xs text-slate-400">
        {method?.checked
          ? <>ransomware.live has no published playbook for <b className="text-slate-200">{group}</b>. Some groups, especially newer or self-styled ones, have no documented techniques yet.</>
          : "This group's playbook hasn't been loaded yet. It is fetched in the background; check back in a few minutes."}
      </p>
    );
  const tools = Object.entries(method.tools || {});
  return (
    <div className="space-y-4">
      <Section title="How they get in">
        {method.initial_access.length === 0 ? (
          <p className="text-xs text-slate-500">No initial-access technique documented.</p>
        ) : (
          <ul className="space-y-1.5">
            {method.initial_access.map((t) => (
              <li key={t.id} className="text-xs">
                <div className="flex flex-wrap items-baseline gap-x-2">
                  <span className="font-medium text-slate-100">{plainName(t.id, t.name)}</span>
                  <Ext href={mitreUrl(t.id)} className="text-[10.5px] text-slate-500">{t.name} · {t.id}</Ext>
                </div>
                {t.details && <div className="text-slate-400">{t.details}</div>}
              </li>
            ))}
          </ul>
        )}
      </Section>
      {method.cves.length > 0 && (
        <Section title="Vulnerabilities they exploit">
          <div className="flex flex-wrap gap-1.5">{method.cves.map((c) => <CveChip key={c.cve_id} c={c} />)}</div>
        </Section>
      )}
      {tools.length > 0 && (
        <Section title="Tools seen">
          <div className="space-y-1">
            {tools.map(([cat, names]) => (
              <div key={cat} className="grid grid-cols-[130px_1fr] gap-2 text-xs">
                <span className="text-slate-500">{TOOL_LABELS[cat] || cat.replace(/([a-z])([A-Z])/g, "$1 $2")}</span>
                <span className="text-slate-300">{[...new Set(names)].join(", ")}</span>
              </div>
            ))}
          </div>
        </Section>
      )}
      {method.tactics.length > 0 && (
        <details className="group">
          <summary className="cursor-pointer text-[11px] font-semibold uppercase tracking-wider text-slate-400 hover:text-slate-200">
            What they do once inside ({method.tactics.reduce((n, t) => n + t.techniques.length, 0)} techniques)
          </summary>
          <div className="mt-2 space-y-2">
            {method.tactics.map((t) => (
              <div key={t.tactic_id}>
                <div className="text-[11px] text-slate-500">{t.tactic}</div>
                <div className="mt-0.5 flex flex-wrap gap-1">
                  {t.techniques.map((x) => (
                    <Ext key={x.id} href={mitreUrl(x.id)} className="rounded bg-slate-800/70 px-1.5 py-0.5 text-[11px] text-slate-300">
                      <span title={x.details}>{x.name}</span>
                    </Ext>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </details>
      )}
      <p className="text-[10.5px] text-slate-500">
        Source: <Ext href={method.profile_url}>ransomware.live group profile</Ext>, mapped to MITRE ATT&CK.
      </p>
    </div>
  );
}
