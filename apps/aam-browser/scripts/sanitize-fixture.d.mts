export interface SanitizeReport {
  textNodes: number;
  attributesReplaced: number;
  attributesRemoved: number;
  elementsRemoved: number;
  elementsRenamed: number;
  commentsRemoved: number;
  urlsRemoved: number;
  idsReplaced: number;
}
export function sanitize(html: string): { html: string; report: SanitizeReport };
export function verify(html: string): string[];
