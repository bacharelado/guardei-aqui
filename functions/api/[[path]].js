export async function onRequest(context) {
  const original = new URL(context.request.url);
  const destino = new URL(original);
  destino.hostname = "guardei-aqui.htl-ita26.workers.dev";
  const req = new Request(destino, context.request);
  if (req.headers.get("origin") === original.origin) {
    req.headers.set("origin", destino.origin);
  }
  return fetch(req);
}
