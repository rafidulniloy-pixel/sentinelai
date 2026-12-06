// Server-side proxy: the browser asks THIS route, this route asks the backend with the ingest key.
// The key stays on the server (never in browser code). Put these in frontend/.env.local:
//   BACKEND_URL=http://localhost:8000
//   INGEST_API_KEY=<same value the backend uses>
export const dynamic = "force-dynamic";

export async function GET() {
  const base = process.env.BACKEND_URL || "http://localhost:8000";
  const key = process.env.INGEST_API_KEY || "";
  try {
    const res = await fetch(`${base}/incidents`, {
      headers: { "X-Ingest-Key": key },
      cache: "no-store",
    });
    if (!res.ok) {
      return Response.json({ error: `backend answered ${res.status}` }, { status: res.status === 401 ? 502 : res.status });
    }
    return Response.json(await res.json());
  } catch (e) {
    return Response.json({ error: "backend not reachable" }, { status: 502 });
  }
}
