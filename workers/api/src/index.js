// API Worker. For now it only answers GET /health with "ok".
// Every other path or method gets 404, so nothing else is reachable.
const HEADERS = {
  "content-type": "text/plain; charset=utf-8",
  "cache-control": "no-store",           // never cache health answers
  "x-content-type-options": "nosniff",   // browsers must not guess the content type
};

export default {
  async fetch(request) {
    const { pathname } = new URL(request.url);
    if (request.method === "GET" && pathname === "/health") {
      return new Response("ok", { headers: HEADERS });
    }
    return new Response("Not found", { status: 404, headers: HEADERS });
  },
};
