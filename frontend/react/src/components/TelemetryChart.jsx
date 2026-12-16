import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

const EMPTY_SENSOR = { total: 0, info: 0, alerts: 0 };

export default function TelemetryChart({ eventSummary = null, predictionStats = null }) {
  const bySensor = eventSummary?.by_sensor || {};
  const suricata = bySensor.suricata || EMPTY_SENSOR;
  const zeek = bySensor.zeek || EMPTY_SENSOR;
  const gateway = bySensor.gateway || EMPTY_SENSOR;

  const buckets = [
    {
      label: "Suricata",
      info: suricata.info ?? 0,
      alerts: suricata.alerts ?? 0,
    },
    {
      label: "Zeek",
      info: zeek.info ?? 0,
      alerts: zeek.alerts ?? 0,
    },
    {
      label: "Gateway",
      info: gateway.info ?? 0,
      alerts: gateway.alerts ?? 0,
    },
    {
      label: "ML Engine",
      info: predictionStats?.benign_total ?? 0,
      alerts: predictionStats?.suspicious_total ?? 0,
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
