import { useEffect, useState } from "react";
import { listSamples } from "../api";
import { timeAgo } from "../lib/format";
import type { HistoryEntry } from "../lib/storage";
import type { SampleApp, ScanOptions, ScannerId } from "../types";
import { Card, EmptyState, Icon, StatusTag } from "./ui";

type Source = "sample" | "import";

export type ScanRequest = { kind: "sample"; sample: SampleApp };

interface NewScanProps {
  options: ScanOptions;
  onOptionsChange: (o: ScanOptions) => void;
  onScan: (req: ScanRequest) => void;
  history: HistoryEntry[];
  onOpenHistory: (entry: HistoryEntry) => void;
  onOpenRoadmap: () => void;
}

export function NewScan({ options, onOptionsChange, onScan, history, onOpenHistory, onOpenRoadmap }: NewScanProps) {
  const [source, setSource] = useState<Source>("sample");
  const [samples, setSamples] = useState<SampleApp[]>([]);
  const [samplesWaking, setSamplesWaking] = useState(false);
  const [selectedSample, setSelectedSample] = useState<string | null>(null);

  useSampleLoader(setSamples, setSamplesWaking);

  const sample = samples.find((s) => s.id === selectedSample);
  const ready = source === "sample" && !!sample;

  const start = () => {
    if (source === "sample" && sample) onScan({ kind: "sample", sample });
  };

  return (
    <div className="newscan">
      <div className="newscan-intro">
        <h1>Validate scanner findings</h1>
        <p>
          Run a scan with multiple SAST tools, deduplicate findings and trace which findings are actually reachable from an entry point, so engineers spend time on what matters the most.
        </p>
      </div>

      <div className="newscan-grid">
        <div className="newscan-main">
          <Card title="1 · Choose a codebase to start scan">
            <div className="segmented" role="tablist">
              <SegButton active={source === "sample"} onClick={() => setSource("sample")} icon="box">
                Sample apps
              </SegButton>

              <SegButton active={source === "import"} onClick={() => setSource("import")} icon="file">
                Import results
              </SegButton>
            </div>

            {source === "sample" && (
              <SampleGrid samples={samples} waking={samplesWaking} selected={selectedSample} onSelect={setSelectedSample} />
            )}

            {source === "import" && (
              <EmptyState
                icon="file"
                title="Bring your own scanner output"
                action={<StatusTag status="planned" onClick={onOpenRoadmap} />}
              >
                <p>
                  Upload SARIF or Semgrep JSON from CI alongside the codebase, and skip straight to validation. Useful when
                  scans already run in your pipeline.
                </p>
              </EmptyState>
            )}
          </Card>

          {history.length > 0 && (
            <Card title="Recent scans">
              <ul className="recent">
                {history.slice(0, 4).map((h) => (
                  <li key={h.id}>
                    <button type="button" className="recent-row" onClick={() => onOpenHistory(h)}>
                      <Icon name={h.target.kind === "sample" ? "box" : "folder"} />
                      <span className="recent-label">{h.target.label}</span>
                      <span className="recent-meta">
                        {h.result.findings.length} findings ·{" "}
                        {h.result.reachability.filter((r) => r.status === "reachable").length} reachable
                      </span>
                      <span className="recent-time">{timeAgo(h.startedAt)}</span>
                      <Icon name="chevronRight" className="muted" />
                    </button>
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </div>

        <aside className="newscan-side">
          <ScanSettings options={options} onChange={onOptionsChange} onOpenRoadmap={onOpenRoadmap} />
          <div className="run-box">
            <button type="button" className="btn btn-primary btn-block" disabled={!ready} onClick={start}>
              <Icon name="play" size={14} />
              {source === "sample" && sample ? `Scan ${sample.name}` : "Run scan"}
            </button>
            <p className="run-note">
              <Icon name="lock" size={12} />
              Sample apps are bundled with the server — nothing is uploaded.
            </p>
          </div>
        </aside>
      </div>
    </div>
  );
}

function SegButton({ active, onClick, icon, children }: { active: boolean; onClick: () => void; icon: "box" | "folder" | "file"; children: string }) {
  return (
    <button type="button" role="tab" aria-selected={active} className={active ? "active" : ""} onClick={onClick}>
      <Icon name={icon} size={14} />
      {children}
    </button>
  );
}

// ---------------------------------------------------------------------------

const RETRY_DELAY_MS = 4000;

function useSampleLoader(setSamples: (s: SampleApp[]) => void, setWaking: (w: boolean) => void) {
  useEffect(() => {
    // Retry indefinitely: a free-tier backend can take a minute to cold-start, and a
    // capped retry used to give up right before it woke (see git history).
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    const tryLoad = (attempt: number) => {
      listSamples()
        .then((result) => {
          if (cancelled) return;
          setSamples(result);
          setWaking(false);
        })
        .catch((err) => {
          console.error(`Could not load sample apps (attempt ${attempt}):`, err);
          if (cancelled) return;
          setWaking(true);
          timer = setTimeout(() => tryLoad(attempt + 1), RETRY_DELAY_MS);
        });
    };
    tryLoad(1);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [setSamples, setWaking]);
}

function SampleGrid({
  samples,
  waking,
  selected,
  onSelect,
}: {
  samples: SampleApp[];
  waking: boolean;
  selected: string | null;
  onSelect: (id: string) => void;
}) {
  if (samples.length === 0) {
    return (
      <div className="loading-line">
        <span className="spinner" />
        {waking ? "Our server takes a little nap when nobody's around. Give it a minute to get back to work." : "Loading sample apps… Our server takes a little nap when nobody's around. Give it a minute to get back to work."}
      </div>
    );
  }
  return (
    <>
      <p className="hint">Small, deliberately vulnerable apps with a verified ground truth. No upload needed.</p>
      <div className="sample-grid" role="radiogroup">
        {samples.map((s) => (
          <button
            key={s.id}
            type="button"
            role="radio"
            aria-checked={selected === s.id}
            className={`sample${selected === s.id ? " selected" : ""}`}
            onClick={() => onSelect(s.id)}
          >
            <span className="sample-head">
              <span className="sample-name">{s.name}</span>
              <span className="sample-radio" />
            </span>
            <span className="sample-desc">{s.description}</span>
          </button>
        ))}
      </div>
    </>
  );
}

// ---------------------------------------------------------------------------

const SCANNERS: { id: ScannerId; name: string; desc: string; live: boolean }[] = [
  { id: "semgrep", name: "Semgrep", desc: "Pattern + taint rules, 30+ languages", live: true },
  { id: "bandit", name: "Bandit", desc: "Python security linter", live: false },
  { id: "codeql", name: "CodeQL", desc: "Dataflow queries", live: false },
];

const RULESETS = [
  { id: "auto", label: "Auto (recommended)", live: true },
  { id: "p/python", label: "p/python", live: false },
  { id: "p/owasp-top-ten", label: "p/owasp-top-ten", live: false },
  { id: "p/security-audit", label: "p/security-audit", live: false },
  { id: "p/secrets", label: "p/secrets", live: false },
];

function ScanSettings({
  options,
  onChange,
  onOpenRoadmap,
}: {
  options: ScanOptions;
  onChange: (o: ScanOptions) => void;
  onOpenRoadmap: () => void;
}) {
  return (
    <Card title="2 · Scan settings" className="settings">
      <fieldset>
        <legend>Scanners</legend>
        {SCANNERS.map((s) => (
          <div key={s.id} className="option-row">
            <label className={`option${s.live ? "" : " disabled"}`}>
              <input type="checkbox" checked={options.scanners.includes(s.id)} disabled={!s.live} readOnly />
              <span className="option-text">
                <span className="option-name">{s.name}</span>
                <span className="option-desc">{s.desc}</span>
              </span>
            </label>
            {!s.live && <StatusTag status="planned" onClick={onOpenRoadmap} />}
          </div>
        ))}
      </fieldset>

      <fieldset>
        <legend>Semgrep ruleset</legend>
        <select
          className="select"
          aria-label="Semgrep ruleset"
          value={options.semgrep_ruleset}
          onChange={(e) => onChange({ ...options, semgrep_ruleset: e.target.value })}
        >
          {RULESETS.map((r) => (
            <option key={r.id} value={r.id} disabled={!r.live}>
              {r.label}
              {r.live ? "" : " — planned"}
            </option>
          ))}
        </select>
      </fieldset>

      <fieldset>
        <legend>Validation stages</legend>
        <label className="option">
          <input type="checkbox" checked disabled />
          <span className="option-text">
            <span className="option-name">Deduplicate</span>
            <span className="option-desc">One finding per location</span>
          </span>
        </label>
        <label className="option">
          {/* Always runs server-side today, so it isn't presented as optional. */}
          <input type="checkbox" checked disabled />
          <span className="option-text">
            <span className="option-name">Reachability</span>
            <span className="option-desc">Call graph from entry points</span>
          </span>
        </label>
        <div className="option-row">
          <label className="option disabled">
            <input type="checkbox" checked={options.analyses.taint} disabled readOnly />
            <span className="option-text">
              <span className="option-name">Taint signal</span>
              <span className="option-desc">Does input reach the sink?</span>
            </span>
          </label>
          <StatusTag status="planned" onClick={onOpenRoadmap} />
        </div>
        <div className="option-row">
          <label className="option disabled">
            <input type="checkbox" checked={options.analyses.exploitability_static} disabled readOnly />
            <span className="option-text">
              <span className="option-name">Exploitability agent</span>
              <span className="option-desc">Tier A static reasoning</span>
            </span>
          </label>
          <StatusTag status="planned" onClick={onOpenRoadmap} />
        </div>
      </fieldset>
    </Card>
  );
}