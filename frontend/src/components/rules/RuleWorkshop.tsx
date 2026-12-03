import Editor from "@monaco-editor/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, Check, Download, GitBranch, Play, Save } from "lucide-react";
import { useState } from "react";
import { Badge } from "@/components/common/Badge";
import { Button } from "@/components/common/Button";
import { Card, CardContent, CardHeader } from "@/components/common/Card";
import { deployRule, fetchRuleHistory, fetchRules, qk, saveRule, testRule } from "@/services/api";
import type { RuleRead, RuleTestResult } from "@/types/api";
import { cn } from "@/utils/cn";

const SURICATA_TEMPLATE = `# Example Suricata rule
alert tcp any any -> any any (msg:"ET MALWARE Suspicious User-Agent"; flow:established,to_server; content:"User-Agent"; http_client_header; pcre:"/User-Agent:.*(bot|crawler|scanner)/i"; metadata:mitre_technique_id T1071.001; sid:1000001; rev:1;)`;

async function fileToBase64(file: File): Promise<string> {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

export function RuleWorkshop() {
  const qc = useQueryClient();
  const { data: rules } = useQuery({ queryKey: qk.rules(), queryFn: fetchRules });
  const [editorContent, setEditorContent] = useState(SURICATA_TEMPLATE);
  const [activeRuleId, setActiveRuleId] = useState<string | null>(null);
  const [testPcap, setTestPcap] = useState<File | null>(null);
  const [testResult, setTestResult] = useState<RuleTestResult | null>(null);

  const { data: history } = useQuery({
    queryKey: ["rule-history", activeRuleId],
    queryFn: () => fetchRuleHistory(activeRuleId ?? ""),
    enabled: Boolean(activeRuleId),
  });

  const saveMutation = useMutation({
    mutationFn: saveRule,
    onSuccess: (saved) => {
      setActiveRuleId(saved.id);
      void qc.invalidateQueries({ queryKey: qk.rules() });
      void qc.invalidateQueries({ queryKey: ["rule-history", saved.id] });
    },
  });

  const testMutation = useMutation({
    mutationFn: testRule,
    onSuccess: setTestResult,
  });

  const deployMutation = useMutation({ mutationFn: deployRule });

  const handleTest = async () => {
    const pcap_base64 = testPcap ? await fileToBase64(testPcap) : undefined;
    testMutation.mutate({ rule_text: editorContent, pcap_base64 });
  };

  const matches = testResult?.matches ?? [];
  const alerts = testResult?.alerts ?? [];
  const packetsProcessed = testResult?.stats?.packets_processed ?? 0;

  return (
    <div className="space-y-6">
      <div className="grid gap-6 lg:grid-cols-3 min-h-[540px]">
        <Card className="lg:col-span-1 h-fit">
          <CardHeader className="flex flex-row items-center justify-between">
            <h3 className="font-semibold">Rules</h3>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setActiveRuleId(null);
                setEditorContent(SURICATA_TEMPLATE);
              }}
            >
              <GitBranch size={14} className="mr-1" />
              New Rule
            </Button>
          </CardHeader>
          <CardContent className="p-0 max-h-[520px] overflow-y-auto">
            <div className="divide-y divide-[hsl(var(--border))]">
              {rules?.map((rule) => (
                <RuleListItem
                  key={rule.id}
                  rule={rule}
                  active={activeRuleId === rule.id}
                  onClick={() => {
                    setActiveRuleId(rule.id);
                    setEditorContent(rule.rule_text);
                  }}
                />
              ))}
            </div>
          </CardContent>
        </Card>

        <Card className="lg:col-span-2 flex flex-col">
          <CardHeader className="flex flex-row items-center justify-between flex-wrap gap-2">
            <h3 className="font-semibold">{activeRuleId ? `Editing ${activeRuleId}` : "New Rule"}</h3>
            <div className="flex flex-wrap items-center gap-2">
              <label className="text-xs text-[hsl(var(--fg-muted))] cursor-pointer">
                <input
                  type="file"
                  accept=".pcap,.pcapng"
                  aria-label="Upload PCAP"
                  className="hidden"
                  onChange={(e) => setTestPcap(e.target.files?.[0] ?? null)}
                />
                <span className="px-2 py-1 rounded border border-[hsl(var(--border))] hover:bg-[hsl(var(--bg-tertiary))]">
                  {testPcap ? testPcap.name : "Select PCAP"}
                </span>
              </label>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setEditorContent(SURICATA_TEMPLATE)}
              >
                <Download size={14} className="mr-1" />
                Template
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => void handleTest()}
                disabled={testMutation.isPending}
              >
                <Play size={14} className="mr-1" />
                Test
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => saveMutation.mutate({ id: activeRuleId, rule_text: editorContent })}
                disabled={saveMutation.isPending}
              >
                <Save size={14} className="mr-1" />
                Save
              </Button>
              <Button
                variant="primary"
                size="sm"
                onClick={() => {
                  if (activeRuleId) {
                    deployMutation.mutate({ rule_id: activeRuleId, targets: ["all"] });
                  }
                }}
                disabled={!activeRuleId || deployMutation.isPending}
              >
                <GitBranch size={14} className="mr-1" />
                Deploy
              </Button>
            </div>
          </CardHeader>
          <CardContent className="flex-1 min-h-[380px]">
            <Editor
              height="360px"
              language="suricata"
              theme="vs-dark"
              value={editorContent}
              onChange={(v) => {
                if (typeof v === "string") setEditorContent(v);
              }}
              options={{
                minimap: { enabled: false },
                lineNumbers: "on",
                folding: true,
                wordWrap: "on",
              }}
            />
          </CardContent>
        </Card>
      </div>

      {testResult ? (
        <Card>
          <CardHeader>
            <h3 className="font-semibold">Test Results</h3>
          </CardHeader>
          <CardContent>
            <div className="grid gap-4 sm:grid-cols-3 mb-4">
              <div className="rounded-lg border border-[hsl(var(--border))] p-3 flex items-center gap-2">
                <Check size={16} />
                <div>
                  <div className="text-xs text-[hsl(var(--fg-muted))]">Matches</div>
                  <div className="text-lg font-semibold">{matches.length}</div>
                </div>
              </div>
              <div className="rounded-lg border border-[hsl(var(--border))] p-3 flex items-center gap-2">
                <AlertCircle size={16} />
                <div>
                  <div className="text-xs text-[hsl(var(--fg-muted))]">Alerts Generated</div>
                  <div className="text-lg font-semibold">{alerts.length}</div>
                </div>
              </div>
              <div className="rounded-lg border border-[hsl(var(--border))] p-3 flex items-center gap-2">
                <Download size={16} />
                <div>
                  <div className="text-xs text-[hsl(var(--fg-muted))]">Packets Processed</div>
                  <div className="text-lg font-semibold">{packetsProcessed.toLocaleString()}</div>
                </div>
              </div>
            </div>
            {testResult.errors.length > 0 ? (
              <div className="text-sm text-[hsl(var(--threat-critical))] space-y-1">
                {testResult.errors.map((err, i) => (
                  <div key={i}>{err}</div>
                ))}
              </div>
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      {history && history.length > 0 ? (
        <Card>
          <CardHeader>
            <h3 className="font-semibold">Git History</h3>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {history.map((v) => (
              <div
                key={v.commit_hash}
                className="flex items-center justify-between border-b border-[hsl(var(--border))] pb-1"
              >
                <span className="font-mono">{v.commit_hash.slice(0, 8)}</span>
                <span>{v.message}</span>
                <span className="text-[hsl(var(--fg-muted))]">{v.timestamp}</span>
              </div>
            ))}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

function RuleListItem({
  rule,
  active,
  onClick,
}: {
  rule: RuleRead;
  active: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        "w-full text-left p-3 hover:bg-[hsl(var(--bg-tertiary))] transition-colors",
        active && "bg-[hsl(var(--ring))]/10 border-l-2 border-[hsl(var(--ring))]",
      )}
    >
      <div className="flex items-center justify-between">
        <span className="font-mono text-sm truncate pr-2">{rule.id}</span>
        <Badge variant={rule.enabled ? "success" : "default"} className="text-xs">
          {rule.enabled ? "Enabled" : "Disabled"}
        </Badge>
      </div>
      <p className="text-xs text-[hsl(var(--fg-muted))] truncate mt-1">{rule.name}</p>
      <div className="flex flex-wrap gap-1 mt-2">
        {rule.mitre_technique_ids.slice(0, 2).map((t) => (
          <Badge key={t} variant="default" className="text-xs">
            {t}
          </Badge>
        ))}
        {rule.mitre_technique_ids.length > 2 ? (
          <Badge variant="default" className="text-xs">
            +{rule.mitre_technique_ids.length - 2}
          </Badge>
        ) : null}
      </div>
    </button>
  );
}
