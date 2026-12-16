import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

export default function TelemetryChart({ events = [], predictions = [] }) {
  const buckets = [
    {
      label: "Suricata",
      info: events.filter((e) => e.source_sensor === "suricata" && e.severity <= 1).length,
      alerts: events.filter((e) => e.source_sensor === "suricata" && e.severity >= 2).length,
    },
    {
      label: "Zeek",
      info: events.filter((e) => e.source_sensor === "zeek" && e.severity <= 1).length,
      alerts: events.filter((e) => e.source_sensor === "zeek" && e.severity >= 2).length,
    },
    {
      label: "Gateway",
      info: events.filter((e) => e.source_sensor === "gateway" && e.severity <= 1).length,
      alerts: events.filter((e) => e.source_sensor === "gateway" && e.severity >= 2).length,
    },
    {
      label: "ML Engine",
      info: predictions.filter((p) => p.classification === "benign").length,
      alerts: predictions.filter((p) => p.classification !== "benign").length,
    },
  ];

  return (
    <div style={{ width: "100%", height: 190 }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={buckets} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
          <XAxis dataKey="label" tick={{ fill: "var(--muted-foreground)", fontSize: 11 }} axisLine={false} tickLine={false} />
          <YAxis allowDecimals={false} tick={{ fill: "var(--muted-foreground)", fontSize: 11 }} axisLine={false} tickLine={false} />
          <Tooltip
            contentStyle={{
              backgroundColor: "var(--popover)",
              borderColor: "var(--border)",
              borderRadius: "8px",
              color: "var(--popover-foreground)",
              fontSize: "12px",
            }}
          />
          <Bar dataKey="info" name="Normal / Info" stackId="a" fill="#3b82f6" radius={[0, 0, 4, 4]} />
          <Bar dataKey="alerts" name="Alerts / Suspicious" stackId="a" fill="#8b5cf6" radius={[4, 4, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

