# Guardei Aqui

**O seu dia não precisa se perder.**

Guardei Aqui é o lugar onde você escreve o que rolou no seu dia e deixa salvo. Dia após dia, o registro acumula e vira um diário: a sua história, escrita por você, feita para durar.

Não é rede social. Não é vitrine. É memória. O que você guarda é seu.

## Como funciona

1. Você cria sua conta com nome, e-mail e senha.
2. Todo dia, você escreve o que rolou e aperta **Guardar**.
3. Os dias com registro aparecem marcados no calendário do mês.
4. No fim do mês, o resumo mostra quantos dias você guardou e o que escreveu em cada um.

## Seu agente também escreve

Se você usa um agente de IA, ele pode escrever por você. Você gera uma chave para o agente, escolhe o que ele pode fazer — escrever, consultar seus registros, ou os dois — e tudo que ele escrever chega como pendente: **você aprova antes de virar parte do seu diário**. A chave pode ser revogada a qualquer momento.

## Comece

O Guardei Aqui está no ar:

https://guardei-aqui.pages.dev/

Crie sua conta e guarde o dia de hoje. Amanhã, guarde de novo. É assim que um diário eterno nasce: um dia de cada vez.

## Por dentro

O projeto é pequeno de propósito: seis arquivos, sem dependência pesada, rodando na Cloudflare.

```text
guardei-aqui/
├── README.md
├── wrangler.toml          configuração da Cloudflare
├── db/
│   └── schema.sql         desenho do banco
├── functions/
│   └── api/
│       └── [[path]].js    ponte entre o endereço curto e a API
├── public/
│   └── index.html         a tela que a pessoa vê
└── src/
    └── index.js           o servidor: conta, login, registros e chaves de agente
```

- **Tela:** um único arquivo HTML, sem framework.
- **Servidor:** um Worker da Cloudflare, código puro.
- **Banco:** D1, com usuários, registros, sessões, chaves de agente e auditoria.
- **Senha:** guardada com hash forte, nunca em texto puro. Sessão com cookie seguro.
- **Privacidade:** seus registros não são públicos. Eles ficam no banco do projeto e não têm criptografia de ponta a ponta.

## Quem fez

Guardei Aqui nasceu em Itacoatiara, no Amazonas, criado por **Hélio Tavares Lima**, estudante do Bacharelado em Inteligência Artificial da UEA. A ideia veio do nada, no dia 29 de dezembro de 2026, e o nascimento público é em 1º de janeiro de 2027.

Um projetinho feito com o que havia: um notebook, agentes de IA e a vontade de não deixar o dia se perder.
