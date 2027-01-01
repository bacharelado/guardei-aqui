# Mudanças

Rascunho, exportação, edição e exclusão de registros, exclusão de conta, recuperação de senha por código, dias anteriores, fuso por pessoa, busca e "Neste dia".

## Publicar (nesta ordem)

1. Testar local: `npx wrangler d1 execute guardei-aqui --local --file=db/schema.sql` (banco local vazio) e `npx wrangler dev --local-protocol=https`.
2. Copiar o banco: `npx wrangler d1 export guardei-aqui --remote --output=../copia.sql`. Nunca envie essa cópia ao GitHub.
3. Migrar, uma única vez: `npx wrangler d1 execute guardei-aqui --remote --file=db/migracao-001.sql`
4. Publicar o Worker (`npx wrangler deploy`) e depois o Pages.

## Limites

- Código ainda não testado.
- A recuperação usa um código, sem e-mail. Quem perder a senha e o código perde o acesso.
- Contas antigas precisam gerar o código em "Minha conta".
- A busca não iguala maiúsculas e minúsculas acentuadas.
