const DIAS_SESSAO = 30;
const ITERACOES = 100000;
const TENTATIVAS_MAXIMAS = 10;
const JANELA_TENTATIVAS_MS = 15 * 60000;
const CORPO_MAXIMO = 32768;
const COOKIE = "__Host-sessao";
const FUSO = "America/Manaus";

class Falha extends Error {
  constructor(status, mensagem) {
    super(mensagem);
    this.status = status;
  }
}

const json = (dados, status = 200, extra = {}) =>
  new Response(JSON.stringify(dados), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...extra
    }
  });

const agora = () => new Date().toISOString();
const uuid = () => crypto.randomUUID();
const base64 = bytes => btoa(String.fromCharCode(...bytes));
const deBase64 = texto => Uint8Array.from(atob(texto), c => c.charCodeAt(0));
const aleatorio = n => crypto.getRandomValues(new Uint8Array(n));
const segredo = () => base64(aleatorio(32)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function sha256(texto) {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(texto));
  return base64(new Uint8Array(bytes));
}

async function derivar(senha, sal, iteracoes) {
  const chave = await crypto.subtle.importKey("raw", new TextEncoder().encode(senha), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: sal, iterations: iteracoes }, chave, 256);
  return new Uint8Array(bits);
}

async function hashSenha(senha) {
  const sal = aleatorio(16);
  return `pbkdf2$${ITERACOES}$${base64(sal)}$${base64(await derivar(senha, sal, ITERACOES))}`;
}

async function conferirSenha(senha, guardado) {
  const [, iteracoes, sal, hash] = guardado.split("$");
  const esperado = deBase64(hash);
  const obtido = await derivar(senha, deBase64(sal), Number(iteracoes));
  let diferenca = esperado.length ^ obtido.length;
  for (let i = 0; i < obtido.length; i++) diferenca |= obtido[i] ^ esperado[i];
  return diferenca === 0;
}

async function lerCorpo(req) {
  if (!(req.headers.get("content-type") || "").toLowerCase().startsWith("application/json")) throw new Falha(415, "Envie JSON.");
  if (!req.body) throw new Falha(400, "Corpo ausente.");
  const leitor = req.body.getReader();
  const partes = [];
  let total = 0;
  for (;;) {
    const { done, value } = await leitor.read();
    if (done) break;
    total += value.byteLength;
    if (total > CORPO_MAXIMO) {
      await leitor.cancel();
      throw new Falha(413, "Requisição grande demais.");
    }
    partes.push(value);
  }
  let dados;
  try {
    dados = JSON.parse(await new Blob(partes).text());
  } catch {
    throw new Falha(400, "JSON inválido.");
  }
  if (!dados || typeof dados !== "object" || Array.isArray(dados)) throw new Falha(400, "JSON inválido.");
  return dados;
}

function campo(valor, maximo, nome) {
  const texto = typeof valor === "string" ? valor.trim() : "";
  if (!texto || [...texto].length > maximo) throw new Falha(400, `Campo inválido: ${nome}.`);
  return texto;
}

function campoSenha(valor) {
  if (typeof valor !== "string" || valor.length < 5 || valor.length > 128) throw new Falha(400, "A senha precisa ter mais de 4 caracteres.");
  return valor;
}

function campoEmail(valor) {
  const email = campo(valor, 120, "e-mail").toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Falha(400, "Campo inválido: e-mail.");
  return email;
}

function campoDia(valor) {
  if (valor === undefined) return new Intl.DateTimeFormat("en-CA", { timeZone: FUSO, year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date());
  if (typeof valor === "string" && /^\d{4}-\d{2}-\d{2}$/.test(valor)) {
    const data = new Date(`${valor}T00:00:00Z`);
    if (!Number.isNaN(data.getTime()) && data.toISOString().slice(0, 10) === valor) return valor;
  }
  throw new Falha(400, "Campo inválido: dia.");
}

const auditar = (env, usuario, ator, atorId, acao, tipo, alvo) =>
  env.DB.prepare("INSERT INTO auditoria (id, usuario_id, ator, ator_id, acao, alvo_tipo, alvo_id) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(uuid(), usuario, ator, atorId, acao, tipo, alvo);

async function novaSessao(env, usuarioId) {
  const token = segredo();
  const expira = new Date(Date.now() + DIAS_SESSAO * 86400000).toISOString();
  const comando = env.DB.prepare("INSERT INTO sessoes (id, usuario_id, token_hash, expira_em) VALUES (?, ?, ?, ?)")
    .bind(uuid(), usuarioId, await sha256(token), expira);
  const cookie = `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${DIAS_SESSAO * 86400}`;
  return { comando, cookie };
}

async function exigirSessao(req, env) {
  const par = (req.headers.get("cookie") || "").split(";").map(p => p.trim()).find(p => p.startsWith(`${COOKIE}=`));
  if (!par) throw new Falha(401, "Entre na sua conta.");
  const sessao = await env.DB.prepare("SELECT id, usuario_id FROM sessoes WHERE token_hash = ? AND revogada_em IS NULL AND expira_em > ?")
    .bind(await sha256(par.slice(COOKIE.length + 1)), agora()).first();
  if (!sessao) throw new Falha(401, "Entre na sua conta.");
  return sessao;
}

async function exigirChave(req, env, permissao) {
  const achado = /^Bearer (ga_[A-Za-z0-9_-]{43})$/.exec(req.headers.get("authorization") || "");
  if (!achado) throw new Falha(401, "Chave inválida.");
  const chave = await env.DB.prepare("SELECT id, usuario_id, nome_agente, pode_escrever, pode_consultar, auto_aprovar FROM chaves_agente WHERE chave_hash = ? AND revogada_em IS NULL")
    .bind(await sha256(achado[1])).first();
  if (!chave) throw new Falha(401, "Chave inválida.");
  if (chave[permissao] !== 1) throw new Falha(403, "Chave sem permissão.");
  return chave;
}

async function listar(env, usuarioId, url, status, padrao, maximo) {
  const limite = Math.min(Math.max(parseInt(url.searchParams.get("limite"), 10) || padrao, 1), maximo);
  const pagina = Math.min(Math.max(parseInt(url.searchParams.get("pagina"), 10) || 1, 1), 10000);
  const mes = url.searchParams.get("mes");
  if (mes !== null && !/^\d{4}-(0[1-9]|1[0-2])$/.test(mes)) throw new Falha(400, "Use o mês no formato AAAA-MM.");
  const filtro = mes ? " AND dia BETWEEN ? AND ?" : "";
  const valores = mes ? [`${mes}-01`, `${mes}-31`] : [];
  const { results } = await env.DB.prepare(`SELECT id, texto, dia, autor, nome_agente, status, criado_em FROM registros WHERE usuario_id = ? AND status = ?${filtro} ORDER BY dia DESC, criado_em DESC, id LIMIT ? OFFSET ?`)
    .bind(usuarioId, status, ...valores, limite + 1, (pagina - 1) * limite).all();
  return json({ registros: results.slice(0, limite), pagina, mais: results.length > limite });
}

async function rotear(req, env) {
  const url = new URL(req.url);
  const rota = `${req.method} ${url.pathname}`;

  if (rota === "POST /api/push") {
    const chave = await exigirChave(req, env, "pode_escrever");
    const corpo = await lerCorpo(req);
    const texto = campo(corpo.texto, 4000, "texto");
    const dia = campoDia(corpo.dia);
    const id = uuid();
    const status = chave.auto_aprovar === 1 ? "aprovado" : "pendente";
    await env.DB.batch([
      env.DB.prepare("INSERT INTO registros (id, usuario_id, texto, dia, autor, chave_id, nome_agente, status) VALUES (?, ?, ?, ?, 'agente', ?, ?, ?)")
        .bind(id, chave.usuario_id, texto, dia, chave.id, chave.nome_agente, status),
      env.DB.prepare("UPDATE chaves_agente SET ultimo_uso_em = ? WHERE id = ?").bind(agora(), chave.id),
      auditar(env, chave.usuario_id, "agente", chave.id, "push_agente", "registro", id)
    ]);
    return json({ id, status }, 201);
  }

  if (rota === "GET /api/consulta") {
    const chave = await exigirChave(req, env, "pode_consultar");
    await env.DB.prepare("UPDATE chaves_agente SET ultimo_uso_em = ? WHERE id = ?").bind(agora(), chave.id).run();
    return listar(env, chave.usuario_id, url, "aprovado", 100, 500);
  }

  const origem = req.headers.get("origin");
  if (req.method !== "GET" && origem && origem !== url.origin) throw new Falha(403, "Origem não permitida.");

  if (rota === "POST /api/conta") {
    const corpo = await lerCorpo(req);
    const nome = campo(corpo.nome, 60, "nome");
    const email = campoEmail(corpo.email);
    const senha = campoSenha(corpo.senha);
    const id = uuid();
    const sessao = await novaSessao(env, id);
    try {
      await env.DB.batch([
        env.DB.prepare("INSERT INTO usuarios (id, nome, email, senha_hash) VALUES (?, ?, ?, ?)").bind(id, nome, email, await hashSenha(senha)),
        sessao.comando,
        auditar(env, id, "usuario", id, "conta_criada", "usuario", id)
      ]);
    } catch (erro) {
      if (String(erro.message).includes("usuarios.email")) throw new Falha(409, "Não foi possível criar a conta com esse e-mail.");
      throw erro;
    }
    return json({ usuario: { id, nome, email } }, 201, { "set-cookie": sessao.cookie });
  }

  if (rota === "POST /api/entrar") {
    const corpo = await lerCorpo(req);
    const email = campoEmail(corpo.email);
    const senha = campoSenha(corpo.senha);
    const usuario = await env.DB.prepare("SELECT id, nome, email, senha_hash FROM usuarios WHERE email = ?").bind(email).first();
    if (usuario) {
      const desde = new Date(Date.now() - JANELA_TENTATIVAS_MS).toISOString();
      const recentes = await env.DB.prepare("SELECT COUNT(*) AS total FROM auditoria WHERE usuario_id = ? AND acao = 'entrada_falhou' AND criado_em > ?")
        .bind(usuario.id, desde).first();
      if (recentes.total >= TENTATIVAS_MAXIMAS) throw new Falha(429, "Muitas tentativas. Espere 15 minutos e tente de novo.");
    }
    let confere = false;
    if (usuario) confere = await conferirSenha(senha, usuario.senha_hash);
    else await derivar(senha, new Uint8Array(16), ITERACOES);
    if (!confere) {
      if (usuario) await auditar(env, usuario.id, "sistema", null, "entrada_falhou", "usuario", usuario.id).run();
      throw new Falha(401, "E-mail ou senha incorretos.");
    }
    const sessao = await novaSessao(env, usuario.id);
    await sessao.comando.run();
    return json({ usuario: { id: usuario.id, nome: usuario.nome, email: usuario.email } }, 200, { "set-cookie": sessao.cookie });
  }

  const sessao = await exigirSessao(req, env);
  const dono = sessao.usuario_id;

  if (rota === "POST /api/sair") {
    await env.DB.prepare("UPDATE sessoes SET revogada_em = ? WHERE id = ? AND usuario_id = ?").bind(agora(), sessao.id, dono).run();
    return json({ ok: true }, 200, { "set-cookie": `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0` });
  }

  if (rota === "GET /api/registros") {
    const status = url.searchParams.get("status") === "pendente" ? "pendente" : "aprovado";
    return listar(env, dono, url, status, 50, 100);
  }

  if (rota === "POST /api/registros") {
    const corpo = await lerCorpo(req);
    const texto = campo(corpo.texto, 4000, "texto");
    const dia = campoDia(corpo.dia);
    const id = uuid();
    await env.DB.prepare("INSERT INTO registros (id, usuario_id, texto, dia, autor, status) VALUES (?, ?, ?, ?, 'usuario', 'aprovado')")
      .bind(id, dono, texto, dia).run();
    return json({ id, dia, status: "aprovado" }, 201);
  }

  if (rota === "POST /api/chaves") {
    const corpo = await lerCorpo(req);
    const nome = campo(corpo.nome, 60, "nome");
    const escrever = corpo.escrever === true ? 1 : 0;
    const consultar = corpo.consultar === true ? 1 : 0;
    const automatico = corpo.automatico === true && escrever ? 1 : 0;
    if (!escrever && !consultar) throw new Falha(400, "Escolha ao menos uma permissão.");
    const id = uuid();
    const chave = `ga_${segredo()}`;
    await env.DB.batch([
      env.DB.prepare("INSERT INTO chaves_agente (id, usuario_id, nome_agente, chave_hash, pode_escrever, pode_consultar, auto_aprovar) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(id, dono, nome, await sha256(chave), escrever, consultar, automatico),
      auditar(env, dono, "usuario", dono, "chave_gerada", "chave", id)
    ]);
    return json({ id, nome, escrever: !!escrever, consultar: !!consultar, automatico: !!automatico, chave }, 201);
  }

  if (rota === "GET /api/chaves") {
    const { results } = await env.DB.prepare("SELECT id, nome_agente, pode_escrever, pode_consultar, auto_aprovar, criada_em, ultimo_uso_em, revogada_em FROM chaves_agente WHERE usuario_id = ? ORDER BY criada_em DESC")
      .bind(dono).all();
    return json({ chaves: results });
  }

  const revogar = /^DELETE \/api\/chaves\/([0-9a-f-]{36})$/.exec(rota);
  if (revogar) {
    const id = revogar[1];
    const [, mudanca] = await env.DB.batch([
      env.DB.prepare("INSERT INTO auditoria (id, usuario_id, ator, ator_id, acao, alvo_tipo, alvo_id) SELECT ?, usuario_id, 'usuario', usuario_id, 'chave_revogada', 'chave', id FROM chaves_agente WHERE id = ? AND usuario_id = ? AND revogada_em IS NULL")
        .bind(uuid(), id, dono),
      env.DB.prepare("UPDATE chaves_agente SET revogada_em = ? WHERE id = ? AND usuario_id = ? AND revogada_em IS NULL")
        .bind(agora(), id, dono)
    ]);
    if (!mudanca.meta.changes) throw new Falha(404, "Não encontrado.");
    return json({ ok: true });
  }

  const decidir = /^POST \/api\/registros\/([0-9a-f-]{36})\/(aprovar|descartar)$/.exec(rota);
  if (decidir) {
    const [, id, acao] = decidir;
    const status = acao === "aprovar" ? "aprovado" : "descartado";
    const [, mudanca] = await env.DB.batch([
      env.DB.prepare("INSERT INTO auditoria (id, usuario_id, ator, ator_id, acao, alvo_tipo, alvo_id) SELECT ?, usuario_id, 'usuario', usuario_id, ?, 'registro', id FROM registros WHERE id = ? AND usuario_id = ? AND status = 'pendente'")
        .bind(uuid(), `registro_${status}`, id, dono),
      env.DB.prepare("UPDATE registros SET status = ?, decidido_em = ? WHERE id = ? AND usuario_id = ? AND status = 'pendente'")
        .bind(status, agora(), id, dono)
    ]);
    if (!mudanca.meta.changes) throw new Falha(404, "Não encontrado.");
    return json({ id, status });
  }

  throw new Falha(404, "Não encontrado.");
}

export default {
  async fetch(req, env) {
    try {
      return await rotear(req, env);
    } catch (erro) {
      if (erro instanceof Falha) return json({ erro: erro.message }, erro.status);
      console.error(erro);
      return json({ erro: "Erro interno." }, 500);
    }
  }
};
