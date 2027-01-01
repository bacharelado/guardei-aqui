ALTER TABLE usuarios ADD COLUMN recuperacao_hash TEXT;
ALTER TABLE usuarios ADD COLUMN fuso TEXT NOT NULL DEFAULT 'America/Manaus';
ALTER TABLE registros ADD COLUMN editado_em TEXT;
