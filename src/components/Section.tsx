import type { ReactNode } from "react";

export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="settings-section" aria-label={title}>
      <span className="section-title">{title}</span>
      <div className="settings-group">{children}</div>
    </section>
  );
}
