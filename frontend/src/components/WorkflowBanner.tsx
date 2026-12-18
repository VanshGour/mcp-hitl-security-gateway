import React from 'react';
import {
  CheckCircle2,
  ClipboardCheck,
  FileCheck2,
  ListChecks,
  ShieldAlert,
  UserCheck,
} from 'lucide-react';

interface WorkflowBannerProps {
  activeStage: number; // 1..6
  pendingCount: number;
}

const STEPS = [
  { num: 1, label: 'Model requests action', icon: ListChecks },
  { num: 2, label: 'Validate arguments', icon: ShieldAlert },
  { num: 3, label: 'Risk policy check', icon: ClipboardCheck },
  { num: 4, label: 'User approves / rejects', icon: UserCheck },
  { num: 5, label: 'Verify & execute', icon: CheckCircle2 },
  { num: 6, label: 'Audit log recorded', icon: FileCheck2 },
];

export const WorkflowBanner: React.FC<WorkflowBannerProps> = ({ activeStage, pendingCount }) => {
  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
          Human-in-the-Loop Execution Pipeline
        </span>
        {pendingCount > 0 && (
          <span className="rounded-full bg-amber-50 px-2.5 py-0.5 text-xs font-semibold text-amber-700">
            Paused at Step 4 • {pendingCount} awaiting sign-off
          </span>
        )}
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
        {STEPS.map((step) => {
          const Icon = step.icon;
          const isCurrent = step.num === activeStage;
          const isDone = step.num < activeStage;
          return (
            <div
              key={step.num}
              className={`flex items-center gap-2 rounded-xl border px-2.5 py-2 transition ${
                isCurrent
                  ? 'border-indigo-300 bg-indigo-50 text-indigo-800'
                  : isDone
                    ? 'border-emerald-200 bg-emerald-50/70 text-emerald-800'
                    : 'border-slate-100 bg-slate-50 text-slate-500'
              }`}
            >
              <span
                className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-xs font-bold ${
                  isCurrent
                    ? 'bg-indigo-600 text-white'
                    : isDone
                      ? 'bg-emerald-600 text-white'
                      : 'bg-white text-slate-500 border border-slate-200'
                }`}
              >
                {step.num}
              </span>
              <div className="min-w-0">
                <Icon className="mb-0.5 h-3.5 w-3.5 opacity-80" />
                <p className="truncate text-[11px] font-medium leading-tight">{step.label}</p>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
