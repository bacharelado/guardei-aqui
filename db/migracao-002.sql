CREATE TABLE IF NOT EXISTS mundo (
  id TEXT NOT NULL PRIMARY KEY,
  usuario_id TEXT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  dia TEXT NOT NULL CHECK (date(dia) IS dia),
  noticias TEXT NOT NULL CHECK (length(trim(noticias)) BETWEEN 1 AND 1000000),
  comentario TEXT CHECK (comentario IS NULL OR length(comentario) <= 1000000),
  criado_em TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  editado_em TEXT,
  UNIQUE (usuario_id, dia)
);

CREATE INDEX IF NOT EXISTS idx_mundo_usuario_dia ON mundo (usuario_id, dia DESC);
