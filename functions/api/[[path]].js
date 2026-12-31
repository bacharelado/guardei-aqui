export async function onRequest(context) {
  const url = new URL(context.request.url);
  url.hostname = "guardei-aqui.htl-ita26.workers.dev";
  return fetch(new Request(url, context.request));
}
