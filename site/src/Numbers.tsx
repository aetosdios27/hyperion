// Measured on a release build; see the footnote. Each row's bar is scaled to the largest
// value in its card, and the main row is the one the headline number comes from.
type Stat = {
  label: string;
  value: string;
  unit: string;
  note: string;
  digits: number;
  rows: readonly { label: string; value: number; main?: true }[];
};

const STATS: readonly Stat[] = [
  {
    label: "Startup",
    value: "4",
    unit: "ms",
    note: "From launch to the proxy accepting connections.",
    digits: 0,
    rows: [
      { label: "median", value: 4, main: true },
      { label: "slowest of 15", value: 5 },
    ],
  },
  {
    label: "Memory",
    value: "13",
    unit: "MB",
    note: "Resident memory while idle, with the proxy and the control plane running.",
    digits: 1,
    rows: [
      { label: "idle", value: 13.3, main: true },
      { label: "after 1,000 requests", value: 14.2 },
    ],
  },
  {
    label: "Added latency",
    value: "0.23",
    unit: "ms",
    note: "Median cost per request, including the policy check and the audit write.",
    // Rows keep three decimals so they visibly subtract to the headline:
    // 0.802 - 0.575 = 0.227, shown as 0.23. Two decimals (0.80 - 0.58) would read as 0.22.
    digits: 3,
    rows: [
      { label: "direct", value: 0.575 },
      { label: "through Hyperion", value: 0.802, main: true },
    ],
  },
];

function StatCard({ stat }: { stat: Stat }) {
  const max = Math.max(...stat.rows.map((row) => row.value));
  return (
    <div className="bg-card flex flex-col rounded-[20px] border border-border p-7">
      <h3 className="text-[15px] text-muted">{stat.label}</h3>
      <p className="mt-3 flex items-baseline gap-1.5 leading-none">
        <span className="text-[64px] tracking-[-0.04em] tabular-nums">{stat.value}</span>
        <span className="text-[19px] text-muted">{stat.unit}</span>
      </p>
      <p className="mt-4 text-[15px] text-muted">{stat.note}</p>
      <dl className="mt-auto grid grid-cols-[auto_1fr_auto] items-center gap-x-4 gap-y-2.5 pt-7 text-[13px] tabular-nums">
        {stat.rows.map((row) => (
          <div key={row.label} className={`contents ${row.main ? "text-fg" : "text-muted"}`}>
            <dt>{row.label}</dt>
            <dd className="h-1">
              <div
                className={`h-full rounded-full ${row.main ? "bg-fg" : "bg-muted/45"}`}
                style={{ width: `${(row.value / max) * 100}%` }}
              />
            </dd>
            <dd className={`text-right ${row.main ? "font-medium" : ""}`}>
              {row.value.toFixed(stat.digits)} {stat.unit}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function Numbers() {
  return (
    <section aria-labelledby="numbers" className="wrap">
      <h2 id="numbers">By the numbers</h2>
      <p className="mt-4 text-[17px] text-muted">Measured, not estimated.</p>
      <div className="mt-12 grid gap-4 lg:grid-cols-3">
        {STATS.map((stat) => (
          <StatCard key={stat.label} stat={stat} />
        ))}
      </div>
      <p className="mt-5 max-w-[640px] text-[13px] text-muted">
        Release build on an Intel Core Ultra 9 185H running Linux. Plain HTTP on loopback. Median of 15 starts and 500
        requests each way.
      </p>
    </section>
  );
}
