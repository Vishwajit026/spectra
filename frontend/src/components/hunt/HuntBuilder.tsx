import { Copy, Download, Play, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/common/Button";
import { Card, CardContent, CardHeader } from "@/components/common/Card";

const FIELDS = [
  { key: "src_ip", label: "Source IP", type: "ip", operators: ["=", "!=", "in", "cidr"] },
  { key: "dst_ip", label: "Destination IP", type: "ip", operators: ["=", "!=", "in", "cidr"] },
  {
    key: "src_port",
    label: "Source Port",
    type: "number",
    operators: ["=", "!=", ">", "<", "between"],
  },
  {
    key: "dst_port",
    label: "Destination Port",
    type: "number",
    operators: ["=", "!=", ">", "<", "between"],
  },
  {
    key: "proto",
    label: "Protocol",
    type: "select",
    options: ["tcp", "udp", "icmp"],
    operators: ["=", "!="],
  },
  {
    key: "threat_score",
    label: "Threat Score",
    type: "number",
    operators: [">", "<", ">=", "<="],
  },
  {
    key: "source",
    label: "Detection Source",
    type: "select",
    options: ["suricata", "supervised", "unsupervised", "graph", "fusion"],
    operators: ["=", "!="],
  },
  { key: "mitre_technique", label: "MITRE Technique", type: "text", operators: ["contains", "="] },
  { key: "ts", label: "Timestamp", type: "datetime", operators: [">", "<", "between"] },
] as const;

export interface Condition {
  id: string;
  field: string;
  operator: string;
  value: string;
  logic: "AND" | "OR";
}

export interface HuntBuilderProps {
  onSaveHunt?: (hunt: { name: string; sql: string; kql: string }) => void;
}

export function HuntBuilder({ onSaveHunt }: HuntBuilderProps) {
  const [conditions, setConditions] = useState<Condition[]>([
    { id: crypto.randomUUID(), field: "", operator: "", value: "", logic: "AND" },
  ]);
  const [name, setName] = useState("");

  const addCondition = (): void =>
    setConditions((prev) => [
      ...prev,
      { id: crypto.randomUUID(), field: "", operator: "", value: "", logic: "AND" },
    ]);

  const removeCondition = (id: string): void =>
    setConditions((prev) => prev.filter((c) => c.id !== id));

  const updateCondition = (id: string, patch: Partial<Condition>): void =>
    setConditions((prev) => prev.map((c) => (c.id === id ? { ...c, ...patch } : c)));

  const toSQL = (): string => {
    const clauses = conditions
      .map((c, i) => {
        const f = FIELDS.find((fld) => fld.key === c.field);
        if (!f) return "";
        const opMap: Record<string, string> = {
          "=": "=",
          "!=": "!=",
          ">": ">",
          "<": "<",
          ">=": ">=",
          "<=": "<=",
          contains: "ILIKE",
          in: "IN",
          cidr: "<<=",
          between: "BETWEEN",
        };
        const op = opMap[c.operator] ?? "=";
        const val = f.type === "ip" || f.type === "text" || f.type === "select" ? `'${c.value}'` : c.value;
        const logic = i === 0 ? "" : c.logic;
        return `${logic} ${c.field} ${op} ${val}`.trim();
      })
      .filter(Boolean);
    const where = clauses.length > 0 ? clauses.join(" ") : "1=1";
    return `SELECT * FROM alerts WHERE ${where} ORDER BY ts DESC LIMIT 1000;`;
  };

  const toKQL = (): string => {
    const clauses = conditions
      .map((c) => {
        const f = FIELDS.find((fld) => fld.key === c.field);
        if (!f) return "";
        const opMap: Record<string, string> = {
          "=": ":",
          "!=": ":",
          ">": ">",
          "<": "<",
          ">=": ">=",
          "<=": "<=",
          contains: ":",
        };
        const op = opMap[c.operator] ?? ":";
        const val = c.operator === "contains" ? `*${c.value}*` : c.value;
        const prefix = c.operator === "!=" ? "NOT " : "";
        return `${prefix}${c.field}${op}${val}`;
      })
      .filter(Boolean);
    return clauses.join(" and ");
  };

  return (
    <Card className="h-full flex flex-col">
      <CardHeader className="flex flex-row items-center justify-between flex-wrap gap-2">
        <h3 className="font-semibold">Hunt Builder</h3>
        <div className="flex gap-2">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              void navigator.clipboard?.writeText(toSQL());
            }}
          >
            <Copy size={14} className="mr-1" />
            Copy SQL
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => onSaveHunt?.({ name: name || "Untitled Hunt", sql: toSQL(), kql: toKQL() })}
          >
            <Download size={14} className="mr-1" />
            Save Hunt
          </Button>
          <Button variant="primary" size="sm">
            <Play size={14} className="mr-1" />
            Run Hunt
          </Button>
        </div>
      </CardHeader>
      <CardContent className="flex-1 overflow-y-auto space-y-3">
        <input
          type="text"
          aria-label="Hunt name"
          placeholder="Hunt name (optional)"
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="w-full px-3 py-2 rounded-lg bg-[hsl(var(--bg-tertiary))] border border-[hsl(var(--border))] text-sm"
        />
        <div className="space-y-2">
          {conditions.map((cond, i) => (
            <ConditionRow
              key={cond.id}
              condition={cond}
              index={i}
              onUpdate={updateCondition}
              onRemove={removeCondition}
              canRemove={conditions.length > 1}
            />
          ))}
        </div>
        <Button variant="secondary" size="sm" onClick={addCondition} className="w-full">
          <Plus size={14} className="mr-1" />
          Add Condition
        </Button>
        <div className="border-t border-[hsl(var(--border))] pt-3 space-y-2">
          <label className="text-sm font-medium block">Generated SQL</label>
          <pre className="bg-[hsl(var(--bg-tertiary))] p-3 rounded text-xs overflow-x-auto font-mono text-[hsl(var(--fg-secondary))]">
            {toSQL()}
          </pre>
          <label className="text-sm font-medium block">Elasticsearch KQL</label>
          <pre className="bg-[hsl(var(--bg-tertiary))] p-3 rounded text-xs overflow-x-auto font-mono text-[hsl(var(--fg-secondary))]">
            {toKQL() || "*"}
          </pre>
        </div>
      </CardContent>
    </Card>
  );
}

interface ConditionRowProps {
  condition: Condition;
  index: number;
  onUpdate: (id: string, patch: Partial<Condition>) => void;
  onRemove: (id: string) => void;
  canRemove: boolean;
}

function ConditionRow({
  condition,
  index,
  onUpdate,
  onRemove,
  canRemove,
}: ConditionRowProps) {
  const field = FIELDS.find((f) => f.key === condition.field);
  return (
    <div className="flex items-center gap-2 flex-wrap">
      {index > 0 ? (
        <select
          aria-label="Boolean logic"
          value={condition.logic}
          onChange={(e) => onUpdate(condition.id, { logic: e.target.value as "AND" | "OR" })}
          className="px-2 py-1 rounded bg-[hsl(var(--bg-tertiary))] border border-[hsl(var(--border))] text-sm"
        >
          <option value="AND">AND</option>
          <option value="OR">OR</option>
        </select>
      ) : null}
      <select
        aria-label="Condition field"
        value={condition.field}
        onChange={(e) => onUpdate(condition.id, { field: e.target.value, operator: "=", value: "" })}
        className="px-2 py-1 rounded bg-[hsl(var(--bg-tertiary))] border border-[hsl(var(--border))] text-sm min-w-[140px]"
      >
        <option value="">Select field</option>
        {FIELDS.map((f) => (
          <option key={f.key} value={f.key}>
            {f.label}
          </option>
        ))}
      </select>
      {field ? (
        <select
          aria-label="Condition operator"
          value={condition.operator}
          onChange={(e) => onUpdate(condition.id, { operator: e.target.value })}
          className="px-2 py-1 rounded bg-[hsl(var(--bg-tertiary))] border border-[hsl(var(--border))] text-sm min-w-[100px]"
        >
          {field.operators.map((op) => (
            <option key={op} value={op}>
              {op}
            </option>
          ))}
        </select>
      ) : null}
      {field ? (
        <input
          aria-label="Condition value"
          type={field.type === "number" ? "number" : "text"}
          value={condition.value}
          onChange={(e) => onUpdate(condition.id, { value: e.target.value })}
          placeholder="Value"
          className="flex-1 min-w-[120px] px-2 py-1 rounded bg-[hsl(var(--bg-tertiary))] border border-[hsl(var(--border))] text-sm"
        />
      ) : null}
      {canRemove ? (
        <button
          type="button"
          aria-label="Remove condition"
          onClick={() => onRemove(condition.id)}
          className="p-1 rounded hover:bg-[hsl(var(--bg-tertiary))] text-[hsl(var(--fg-muted))]"
        >
          <Trash2 size={14} />
        </button>
      ) : null}
    </div>
  );
}
