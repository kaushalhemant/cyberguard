import React from 'react';
import { X, BookOpen, ArrowRight } from 'lucide-react';
import { getViewGuide, TOOL_INDEX } from '../lib/viewGuide';
import { useEscapeKey } from '../lib/useEscapeKey';

interface HelpGuideModalProps {
  isOpen: boolean;
  onClose: () => void;
  activeTab: string;
  onNavigate: (tab: string) => void;
}

export default function HelpGuideModal({ isOpen, onClose, activeTab, onNavigate }: HelpGuideModalProps) {
  useEscapeKey(isOpen, onClose);
  if (!isOpen) return null;

  const guide = getViewGuide(activeTab);

  return (
    <div
      className="fixed inset-0 z-[60] bg-black/75 backdrop-blur-xs flex items-center justify-center p-3 sm:p-4"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-labelledby="guide-modal-title"
    >
      <div
        className="bg-[#262626] border border-[#393939] rounded-sm w-full max-w-3xl max-h-[90vh] flex flex-col shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between gap-3 border-b border-[#393939] px-4 sm:px-5 py-3.5 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-7 h-7 rounded bg-blue-500/10 border border-blue-500/30 flex items-center justify-center text-blue-400 shrink-0">
              <BookOpen className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h3 id="guide-modal-title" className="font-display font-bold text-sm uppercase tracking-wider text-white">
                Quick Guide
              </h3>
              <p className="text-[11px] text-slate-400 font-sans truncate">Plain words. No security degree needed.</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-white rounded hover:bg-[#393939] transition-colors"
            aria-label="Close guide"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-4 sm:p-5 space-y-5 overflow-y-auto font-sans">
          {/* Current page */}
          <section className="space-y-3">
            <div>
              <span className="text-[10px] font-mono uppercase tracking-wider text-blue-400">This page</span>
              <h4 className="text-base font-semibold text-white mt-0.5">{guide.title}</h4>
              <p className="text-xs text-slate-300 leading-relaxed mt-1">{guide.what}</p>
            </div>

            <div className="bg-[#161616] border border-[#393939] rounded-sm p-3.5">
              <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 mb-2">How to use it</div>
              <ol className="space-y-2">
                {guide.steps.map((step, i) => (
                  <li key={i} className="flex items-start gap-2.5 text-xs text-slate-200 leading-relaxed">
                    <span className="w-5 h-5 rounded-full bg-blue-500/15 border border-blue-500/40 text-blue-300 font-mono text-[10px] flex items-center justify-center shrink-0 mt-px">
                      {i + 1}
                    </span>
                    <span>{step}</span>
                  </li>
                ))}
              </ol>
            </div>

            {guide.terms.length > 0 && (
              <div>
                <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 mb-2">What the words mean</div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {guide.terms.map((t) => (
                    <div key={t.term} className="bg-[#2C2C2C] border border-[#393939] rounded-sm p-2.5">
                      <div className="text-[11px] font-mono font-semibold text-blue-300">{t.term}</div>
                      <div className="text-xs text-slate-300 leading-relaxed mt-0.5">{t.plain}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>

          {/* All tools */}
          <section className="space-y-3 border-t border-[#393939] pt-4">
            <div>
              <h4 className="text-sm font-semibold text-white">All tools in this console</h4>
              <p className="text-xs text-slate-400 mt-0.5">Pick a tool to open it. Each line says what the tool does.</p>
            </div>
            <div className="space-y-4">
              {TOOL_INDEX.map((group) => (
                <div key={group.label}>
                  <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 mb-1.5">{group.label}</div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {group.items.map((item) => {
                      const isActive = item.id === activeTab;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => {
                            onNavigate(item.id);
                            onClose();
                          }}
                          className={`p-2.5 rounded-sm border text-left transition-colors cursor-pointer ${
                            isActive
                              ? 'bg-blue-600/15 border-blue-500/50'
                              : 'bg-[#161616] border-[#393939] hover:border-[#525252] hover:bg-[#2C2C2C]'
                          }`}
                        >
                          <div className={`flex items-center justify-between gap-2 text-xs font-semibold ${isActive ? 'text-blue-300' : 'text-slate-200'}`}>
                            <span>{item.label}</span>
                            <ArrowRight className="w-3.5 h-3.5 shrink-0 text-slate-500" />
                          </div>
                          <div className="text-[11px] text-slate-400 leading-snug mt-0.5">{item.hint}</div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between gap-3 border-t border-[#393939] px-4 sm:px-5 py-3 shrink-0">
          <span className="text-[11px] font-mono text-slate-500 hidden sm:inline">Press Esc to close</span>
          <button
            onClick={onClose}
            className="btn-soc btn-soc-primary px-4 py-1.5 text-xs cursor-pointer"
          >
            Got it
          </button>
        </div>
      </div>
    </div>
  );
}
