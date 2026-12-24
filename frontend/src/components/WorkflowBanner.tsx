import React from 'react';
import { Check } from 'lucide-react';

interface WorkflowBannerProps {
  activeStage: number; // 1..6
  pendingCount: number;
}

const STEPS = [
  { num: 1, label: 'Request' },
  { num: 2, label: 'Validate Args' },
  { num: 3, label: 'Policy Gate' },
  { num: 4, label: 'Human Sign-Off' },
  { num: 5, label: 'Token Verify' },
  { num: 6, label: 'Audit Chain' },
];

export const WorkflowBanner: React.FC<WorkflowBannerProps> = ({ activeStage, pendingCount }) => {
  return (
    <div className="rounded-lg border border-zinc-200 bg-white px-5 py-3.5">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <span className="text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">
          Execution Pipeline
        </span>
        {pendingCount > 0 ? (
          <span className="font-mono text-[11px] font-medium text-amber-700">
            Paused at Step 4 · {pendingCount} awaiting sign-off
          </span>
        ) : (
          <span className="font-mono text-[11px] text-zinc-400">
            Step {activeStage} / 6
          </span>
        )}
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {STEPS.map((step, idx) => {
          const isCurrent = step.num === activeStage;
          const isDone = step.num < activeStage;
          return (
            <div key={step.num} className="relative flex items-center gap-2.5">
              <span
                className={`font-mono flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-semibold transition ${
                  isCurrent
                    ? 'bg-zinc-900 text-white ring-4 ring-zinc-100'
                    : isDone
                      ? 'bg-emerald-600 text-white'
                      : 'border border-zinc-300 bg-white text-zinc-400'
                }`}
              >
                {isDone ? <Check className="h-3 w-3" /> : step.num}
              </span>
              <span
                className={`truncate text-xs ${
                  isCurrent
                    ? 'font-semibold text-zinc-950'
                    : isDone
                      ? 'font-medium text-zinc-700'
                      : 'text-zinc-400'
                }`}
              >
                {step.label}
              </span>
              {idx < STEPS.length - 1 && (
                <span className="hidden h-px flex-1 bg-zinc-200 lg:block" />
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
