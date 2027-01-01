CREATE TABLE usuarios (
  id TEXT NOT NULL PRIMARY KEY,
  nome TEXT NOT NULL CHECK (length(trim(nome)) BETWEEN 1 AND 60),
  email TEXT NOT NULL COLLATE NOCASE UNIQUE CHECK (length(email) BETWEEN 3 AND 120),
  senha_hash TEXT NOT NULL,
  recuperacao_hash TEXT,
  fuso TEXT NOT NULL DEFAULT 'America/Manaus',
  criado_em TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE chaves_agente (
  id TEXT NOT NULL PRIMARY KEY,
  usuario_id TEXT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  nome_agente TEXT NOT NULL CHECK (length(trim(nome_agente)) BETWEEN 1 AND 60),
  chave_hash TEXT NOT NULL UNIQUE,
  pode_escrever INTEGER NOT NULL DEFAULT 0 CHECK (pode_escrever IN (0,1)),
  pode_consultar INTEGER NOT NULL DEFAULT 0 CHECK (pode_consultar IN (0,1)),
  auto_aprovar INTEGER NOT NULL DEFAULT 0 CHECK (auto_aprovar IN (0,1)),
  criada_em TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  ultimo_uso_em TEXT,
  revogada_em TEXT,
  UNIQUE (id, usuario_id)
);

CREATE TABLE registros (
  id TEXT NOT NULL PRIMARY KEY,
  usuario_id TEXT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  texto TEXT NOT NULL CHECK (length(trim(texto)) BETWEEN 1 AND 4000),
  dia TEXT NOT NULL CHECK (date(dia) IS dia),
  autor TEXT NOT NULL CHECK (autor IN ('usuario','agente')),
  chave_id TEXT,
  nome_agente TEXT,
  status TEXT NOT NULL DEFAULT 'pendente' CHECK (status IN ('aprovado','pendente','descartado')),
  criado_em TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  decidido_em TEXT,
  editado_em TEXT,
  FOREIGN KEY (chave_id, usuario_id) REFERENCES chaves_agente(id, usuario_id),
  CHECK (
    (autor = 'usuario' AND chave_id IS NULL AND nome_agente IS NULL)
    OR
    (autor = 'agente' AND chave_id IS NOT NULL AND nome_agente IS NOT NULL)
  )
);

CREATE TABLE sessoes (
  id TEXT NOT NULL PRIMARY KEY,
  usuario_id TEXT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  criada_em TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  expira_em TEXT NOT NULL,
  revogada_em TEXT,
  CHECK (expira_em > criada_em)
);

CREATE TABLE auditoria (
  id TEXT NOT NULL PRIMARY KEY,
  usuario_id TEXT REFERENCES usuarios(id) ON DELETE SET NULL,
  ator TEXT NOT NULL CHECK (ator IN ('usuario','agente','sistema')),
  ator_id TEXT,
  acao TEXT NOT NULL,
  alvo_tipo TEXT,
  alvo_id TEXT,
  criado_em TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE INDEX idx_registros_usuario_dia ON registros (usuario_id, dia DESC, criado_em DESC);

CREATE INDEX idx_registros_pendentes ON registros (usuario_id, criado_em DESC) WHERE status = 'pendente';

CREATE INDEX idx_chaves_usuario ON chaves_agente (usuario_id, revogada_em);

CREATE INDEX idx_sessoes_usuario ON sessoes (usuario_id);

CREATE INDEX idx_sessoes_expiracao ON sessoes (expira_em);

CREATE INDEX idx_auditoria_usuario ON auditoria (usuario_id, criado_em DESC);
