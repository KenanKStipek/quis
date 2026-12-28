// The store screenshots' demo page (e2e/demo.html): shows every body the page POSTs to /send — what
// the "model" receives — in the side panel. Loaded before site.ts, in the page's own world.
const wire = document.getElementById('wire');
const send = window.fetch.bind(window);
window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
  if (wire && typeof init?.body === 'string') {
    const line = document.createElement('div');
    line.textContent = init.body;
    wire.append(line);
  }
  return send(input, init);
};
